import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

import "./index.css";
import { StatusPage } from "./pages/StatusPage";

const root = document.getElementById("root");
if (!root) {
  throw new Error("Élément #root introuvable dans index.html");
}
createRoot(root).render(
  <StrictMode>
    <StatusPage />
  </StrictMode>,
);
