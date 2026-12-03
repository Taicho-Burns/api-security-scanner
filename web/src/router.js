// A tiny hash router: "#/", "#/audit", "#/project/3", "#/project/3/agent".
// The URL hash survives a page refresh, so you stay on the same page, and it
// needs no routing support from the server.

/** Turn the current URL hash into { page, id, tab }. */
export function parseHash() {
  const parts = window.location.hash.replace(/^#\/?/, "").split("/").filter(Boolean);
  if (parts[0] === "project" && parts[1]) return { page: "project", id: Number(parts[1]), tab: parts[2] || "overview" };
  if (parts[0] === "audit") return { page: "audit" };
  return { page: "projects" };
}

/** Go to another page; App listens for "hashchange" and re-renders. */
export function navigate(path) {
  window.location.hash = path;
}
