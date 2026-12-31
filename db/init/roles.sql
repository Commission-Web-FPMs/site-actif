-- Schéma source. Créer la base et attribuer les privilèges séparément.
CREATE TABLE IF NOT EXISTS users (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  email VARCHAR(255) NOT NULL UNIQUE,
  password_hash VARCHAR(255) NOT NULL,
  role ENUM('user','admin') NOT NULL DEFAULT 'user',
  is_confirmed TINYINT(1) NOT NULL DEFAULT 0,
  confirmation_sent_at DATETIME NULL,
  confirmed_at DATETIME NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS pc_states (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  pc_id VARCHAR(64) NOT NULL UNIQUE,
  `current_user` VARCHAR(255) NULL,
  status VARCHAR(64) NOT NULL DEFAULT 'unknown',
  last_seen DATETIME NOT NULL,
  last_event_at DATETIME NOT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  INDEX idx_pc_states_last_seen (last_seen)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS pc_sessions (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  pc_id VARCHAR(64) NOT NULL,
  username VARCHAR(255) NOT NULL,
  started_at DATETIME NOT NULL,
  ended_at DATETIME NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_pc_sessions_pc_id (pc_id),
  INDEX idx_pc_sessions_username (username),
  INDEX idx_pc_sessions_started_at (started_at),
  INDEX idx_pc_sessions_ended_at (ended_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS user_activity_alerts (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  owner_user_id INT UNSIGNED NOT NULL,
  monitored_username VARCHAR(255) NOT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  CONSTRAINT fk_user_activity_alerts_owner
    FOREIGN KEY (owner_user_id) REFERENCES users(id)
    ON DELETE CASCADE,
  CONSTRAINT uq_user_activity_alerts_owner_target
    UNIQUE (owner_user_id, monitored_username),
  INDEX idx_user_activity_alerts_monitored_username (monitored_username)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS observed_users (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  normalized_username VARCHAR(255) NOT NULL UNIQUE,
  display_username VARCHAR(255) NOT NULL,
  first_seen_at DATETIME NOT NULL,
  last_seen_at DATETIME NOT NULL,
  last_pc_id VARCHAR(64) NULL,
  last_status VARCHAR(64) NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  INDEX idx_observed_users_last_seen_at (last_seen_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS pc_activity_events (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  pc_id VARCHAR(64) NOT NULL,
  previous_username VARCHAR(255) NULL,
  username VARCHAR(255) NULL,
  previous_status VARCHAR(64) NULL,
  status VARCHAR(64) NOT NULL,
  occurred_at DATETIME NOT NULL,
  INDEX idx_pc_activity_occurred_at (occurred_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
