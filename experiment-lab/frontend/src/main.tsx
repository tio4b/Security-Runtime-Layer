import "@fontsource-variable/manrope";
import "@fontsource-variable/unbounded";
import "@fontsource-variable/jetbrains-mono";
import "./styles.css";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Link, Navigate, Route, Routes } from "react-router";
import { Builder } from "./Builder";
import { ErrorState, Layout } from "./components/Layout";
import { HistoryPage } from "./HistoryPage";
import { RunPage } from "./RunPage";

createRoot(document.getElementById("root")!).render(
  <BrowserRouter>
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<Navigate replace to="/experiments/new" />} />
        <Route path="experiments/new" element={<Builder />} />
        <Route path="runs" element={<HistoryPage />} />
        <Route path="runs/:runId" element={<RunPage />} />
        <Route path="*" element={<ErrorState>Страница не найдена. <Link to="/experiments/new">К конструктору</Link></ErrorState>} />
      </Route>
    </Routes>
  </BrowserRouter>,
);
