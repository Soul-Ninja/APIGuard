type ThemeMode = "light" | "dark";

export function ThemeToggle({ theme, onChange }: { theme: ThemeMode; onChange: (theme: ThemeMode) => void }) {
  return (
    <div className="mode-toggle" role="group" aria-label="Color mode">
      <button type="button" aria-pressed={theme === "light"} onClick={() => onChange("light")}>
        <span aria-hidden="true">☼</span> Light
      </button>
      <button type="button" aria-pressed={theme === "dark"} onClick={() => onChange("dark")}>
        <span aria-hidden="true">☾</span> Dark
      </button>
    </div>
  );
}
