import React from "react";
import { createRoot } from "react-dom/client";
import { Theme } from "@astryxdesign/core/theme";
import { neutralTheme } from "@astryxdesign/theme-neutral/built";
import "@astryxdesign/core/reset.css";
import "@astryxdesign/core/astryx.css";
import "@astryxdesign/theme-neutral/theme.css";
import "./style.css";
import { readConsoleModules } from "./console-layout.jsx";
import { components } from "./extensions/components.jsx";
import { ConsoleApp } from "./shell/ConsoleApp.jsx";
import { SessionProvider } from "./shell/SessionProvider.jsx";
import { previewPath } from "./client.mjs";

const { LegacyPreview } = components;
const modules = readConsoleModules();
const standalone = modules.recoveryStandalone || !modules.unified ||
  location.pathname !== previewPath && !modules.businessJarvis;
createRoot(document.getElementById("app")).render(<Theme theme={neutralTheme} mode="light">
  {standalone ? LegacyPreview && <LegacyPreview modules={modules}/> :
    <SessionProvider modules={modules}><ConsoleApp/></SessionProvider>}
</Theme>);
