// Small wrapper around fetch for the platform API.
// Every request sends JSON (the server rejects other content types on writes,
// which is part of its CSRF protection) and errors become exceptions that
// carry the server's message, so pages can just show `error.message`.

/** An error from the platform, with its HTTP status (e.g. 401, 403). */
export class ApiError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
}

/** Call the platform API and return the parsed JSON reply. */
export async function api(path, { method = "GET", body } = {}) {
  const res = await fetch(path, {
    method,
    credentials: "same-origin",                     // send the session cookie, but only to this site
    headers: { "Content-Type": "application/json" },
    // A POST always carries a JSON body (at least "{}"), because the server
    // refuses writes that are not JSON.
    body: body === undefined ? (method === "GET" ? undefined : "{}") : JSON.stringify(body),
  });
  let data = null;
  try {
    data = await res.json();
  } catch {
    /* empty or non-JSON body */
  }
  if (!res.ok) throw new ApiError((data && data.error) || `HTTP ${res.status}`, res.status);
  return data;
}

/** Shortcut for a POST request. */
export const post = (path, body) => api(path, { method: "POST", body });
