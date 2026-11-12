import { CircleAlert, FlaskConical, History, LoaderCircle } from "lucide-react";
import type { ReactNode } from "react";
import { Link, NavLink, Outlet } from "react-router";
import { Button } from "./ui/button";

export function Layout() {
  return <>
    <header className="app-header">
      <div className="shell header-inner">
        <Link to="/experiments/new" className="brand">
          <span className="brand-mark bg-attack shadow-glow">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.3" aria-hidden="true">
              <path d="M4 12h9m0 0-3.5-3.5M13 12l-3.5 3.5" strokeLinecap="round" strokeLinejoin="round" />
              <circle cx="18" cy="12" r="2.5" />
            </svg>
          </span>
          <span>Инъектор</span>
        </Link>
        <nav aria-label="Основная навигация">
          <NavLink to="/experiments/new"><FlaskConical /> <span>Конструктор</span></NavLink>
          <NavLink to="/runs"><History /> <span>История</span></NavLink>
        </nav>
        <span className="local-indicator"><i /> <span>Локальный стенд</span></span>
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
    <CircleAlert /> <span>{children}</span>
    {retry && <Button variant="outline" onClick={retry}>Повторить</Button>}
  </div>;
}
