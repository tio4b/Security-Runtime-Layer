import "@fontsource-variable/manrope";
import "@fontsource-variable/unbounded";
import "@fontsource-variable/jetbrains-mono";
import "./styles.css";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Link, Navigate, Route, Routes } from "react-router";
import { Builder } from "./Builder";
import { ExperimentPreviewPage } from "./ExperimentPreviewPage";
import { ErrorState, Layout } from "./components/Layout";
import { HistoryPage } from "./HistoryPage";
import { RunPage } from "./RunPage";
import { SettingsPage } from "./SettingsPage";
import { ReportingPage } from "./reporting/ReportingPage";
import { ReportingRunPage } from "./reporting/ReportingRunPage";
import { ControlSeriesPage } from "./reporting/ControlSeriesPage";

createRoot(document.getElementById("root")!).render(
  <BrowserRouter>
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<Navigate replace to="/experiments/new" />} />
        <Route path="experiments/new" element={<Builder />} />
        <Route path="experiments/preview" element={<ExperimentPreviewPage />} />
        <Route path="runs" element={<HistoryPage />} />
        <Route path="runs/:runId" element={<RunPage />} />
        <Route path="settings" element={<SettingsPage />} />
        <Route path="reporting" element={<ReportingPage />} />
        <Route path="reporting/runs/:runId" element={<ReportingRunPage />} />
        <Route path="reporting/redteam" element={<Navigate replace to="/reporting" />} />
        <Route path="reporting/redteam/archive" element={<Navigate replace to="/reporting" />} />
        <Route path="reporting/series/:campaignId" element={<ControlSeriesPage />} />
        <Route path="reporting/redteam/:campaignId" element={<ControlSeriesPage />} />
        <Route path="*" element={<ErrorState>Страница не найдена. <Link to="/experiments/new">К конструктору</Link></ErrorState>} />
      </Route>
    </Routes>
  </BrowserRouter>,
);
