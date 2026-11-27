import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

import { App } from "./App";
import "./styles.css";
import "./legacy.css";
import "./ui/ui.css";
import "./shell/shell.css";
import "./views/PlanRecordView.css";
import "./views/views.css";

const root = document.getElementById("root");
if (!root) throw new Error("Portal root element is missing");

createRoot(root).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
