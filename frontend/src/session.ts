type User = { role: string; email: string; id: number };

export async function api(path: string, options: RequestInit = {}) {
  const response = await fetch(path, {
    credentials: "same-origin", cache: "no-store", signal: AbortSignal.timeout(10000), ...options,
  });
  if (response.status === 401 && path !== "/api/me") location.replace("/login/");
  if (response.status === 403 && options.method !== "PUT") location.replace("/");
  if (!response.ok) throw new Error("Request failed");
  return response.json();
}

export const account: Promise<User | null> = api("/api/me").catch(() => null);
export const validation: Promise<boolean | null> = api("/api/health")
  .then((data) => data.validation === true)
  .catch(() => null);
