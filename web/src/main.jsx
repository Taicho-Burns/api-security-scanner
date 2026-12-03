// Entry point: esbuild starts here and bundles everything it imports into
// server/static/app.js (and the CSS into app.css).
import { createRoot } from "react-dom/client";
import App from "./App.jsx";
import "./styles.css";

// Draw the dashboard into <div id="root"> in server/static/index.html.
createRoot(document.getElementById("root")).render(<App />);
