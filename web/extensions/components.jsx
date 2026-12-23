import { AgentConsole } from "../pages/agent/AgentConsole.jsx";
import { AgentStatsPage } from "../pages/agent/AgentStatsPage.jsx";
import { RemoteDesktopDialog } from "../pages/devices/RemoteDesktopDialog.jsx";
import { RemoteDesktopPickerDialog } from "../pages/devices/RemoteDesktopPickerDialog.jsx";
import { Canary } from "../pages/jarvis/Canary.jsx";
import { Incidents } from "../pages/jarvis/Incidents.jsx";
import { Recovery, CreateProposal } from "../pages/jarvis/Recovery.jsx";
import { Shadow } from "../pages/jarvis/Shadow.jsx";
import { Signing } from "../pages/jarvis/Signing.jsx";
import { MultiEntryPage } from "../multi-entry.jsx";
import { ReleaseReviewPage } from "../release-review.jsx";
import { ShadowReviewPage } from "../shadow-review.jsx";
import { LegacyPreview } from "../legacy/LegacyPreview.jsx";
import "../pages/jarvis/governance.css";

export const components = {
  LegacyPreview, CreateProposal, AgentConsole, AgentStatsPage, RemoteDesktopDialog, RemoteDesktopPickerDialog, Canary, Incidents, Recovery, Shadow, Signing, MultiEntryPage, ReleaseReviewPage, ShadowReviewPage
};
