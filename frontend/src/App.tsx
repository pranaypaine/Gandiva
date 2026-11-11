import { useEffect, useState } from "react";
import { Link, Outlet } from "react-router-dom";

function ThemeToggle() {
  const [theme, setTheme] = useState<string>(
    () => document.documentElement.getAttribute("data-theme") || "dark",
  );

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    try {
      localStorage.setItem("gandiva-theme", theme);
    } catch {
      /* ignore */
    }
  }, [theme]);

  return (
    <button
      className="theme-toggle"
      onClick={() => setTheme(theme === "dark" ? "light" : "dark")}
      title="Toggle theme"
    >
      {theme === "dark" ? "☀ Light" : "☾ Dark"}
    </button>
  );
}

export default function App() {
  return (
    <>
      <header className="topbar">
        <Link to="/" className="brand">
          GAN<span>DIVA</span>
        </Link>
        <span className="pill">authorized pentesting console</span>
        <div className="spacer" />
        <ThemeToggle />
      </header>
      <main className="container">
        <Outlet />
      </main>
    </>
  );
}
