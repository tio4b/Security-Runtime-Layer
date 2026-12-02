import { LoaderCircle } from "lucide-react";
import type { ReactNode } from "react";
import { Link, NavLink, Outlet } from "react-router";
import { Button } from "./ui/button";

export function Layout() {
  return <>
    <header className="app-header">
      <div className="shell header-inner">
        <Link to="/experiments/new" className="brand">
          <span>Инъектор</span>
        </Link>
        <nav aria-label="Основная навигация">
          <NavLink to="/experiments/new">AgentDojo</NavLink>
          <NavLink to="/reporting">Data Reporting</NavLink>
          <NavLink to="/runs">История</NavLink>
          <NavLink to="/settings">Настройки</NavLink>
        </nav>
      </div>
    </header>
    <main className="shell main"><Outlet /></main>
  </>;
}

export function PageIntro({ title, description, action, eyebrow }: {
  title: string; description?: string; action?: ReactNode; eyebrow?: ReactNode;
}) {
  return <div className="page-intro">
    <div>
      {eyebrow && <div className="eyebrow">{eyebrow}</div>}
      <h1>{title}</h1>
      {description && <p>{description}</p>}
    </div>
    {action}
  </div>;
}

export function Loading({ children }: { children: ReactNode }) {
  return <div className="feedback" role="status"><LoaderCircle className="animate-spin" /> {children}</div>;
}

export function ErrorState({ children, retry }: { children: ReactNode; retry?: () => void }) {
  return <div className="feedback error-box" role="alert">
    <span>{children}</span>
    {retry && <Button variant="outline" onClick={retry}>Повторить</Button>}
  </div>;
}
