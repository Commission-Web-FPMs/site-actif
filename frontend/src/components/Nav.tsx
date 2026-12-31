import { useState, useEffect } from "react";

type Me = {
  email?: string;
  role?: string;
};

export default function Nav() {
  const [me, setMe] = useState<Me | null>(null);
  const [role, setRole] = useState("guest");

  useEffect(() => {
    const controller = new AbortController();
    fetch("/api/me", { credentials: "include", signal: controller.signal })
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (!data) return;
        setMe(data);
        setRole(data.role || "guest");
      })
      .catch(() => {
        setMe(null);
        setRole("guest");
      });
    return () => controller.abort();
  }, []);

  const logout = async () => {
    await fetch("/api/auth/logout", { method: "POST", credentials: "include" });
    setMe(null);
    setRole("guest");
    window.location.href = "/";
  };

  return (
    <nav className="w-full border-b border-white/5 bg-[#0f1730] text-white">
      <div className="mx-auto flex max-w-6xl flex-col gap-4 px-4 py-4 lg:flex-row lg:items-center lg:justify-between">
        <div>
          <h1 className="text-2xl font-semibold">Monitoring interne</h1>
          <p className="text-sm text-white/70">
            Visualisez l’état des PC
          </p>
        </div>

        <div className="flex flex-col gap-2 text-sm text-white/80 lg:text-right">
          {me ? (
            <>
              <span className="text-base font-medium text-white">{me.email}</span>
              <span className="text-xs uppercase tracking-widest text-white/60">
                Rôle : {role}
              </span>
              <div className="mt-2 flex flex-wrap justify-end gap-2">
                {role === "admin" ? (
                  <>
                    <a
                      href="/notifications"
                      className="inline-flex items-center justify-center rounded-full border border-white/20 px-4 py-2 text-sm font-semibold text-white transition hover:bg-white/10"
                    >
                      Alertes mail
                    </a>
                    <a
                      href="/admin"
                      className="inline-flex items-center justify-center rounded-full border border-[#ff6b81]/50 px-4 py-2 text-sm font-semibold text-[#ffd3da] transition hover:bg-[#ff6b81]/10"
                    >
                      Admin
                    </a>
                  </>
                ) : null}
              </div>
              <button
                onClick={logout}
                className="inline-flex items-center justify-center rounded-full bg-white/10 px-4 py-2 text-sm font-semibold text-white transition hover:bg-white/20"
              >
                Se déconnecter
              </button>
            </>
          ) : (
            <div className="flex flex-wrap gap-2">
              <a
                href="/login"
                className="inline-flex items-center rounded-full border border-white/30 px-4 py-2 text-sm font-semibold text-white hover:bg-white/10"
              >
                Connexion
              </a>
              <a
                href="/register"
                className="inline-flex items-center rounded-full bg-white px-4 py-2 text-sm font-semibold text-[#0f1730] hover:opacity-80"
              >
                Demander un accès
              </a>
            </div>
          )}
        </div>
      </div>
    </nav>
  );
}
