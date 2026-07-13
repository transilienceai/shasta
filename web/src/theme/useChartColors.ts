import { useMemo } from "react";
import { useThemeOptional } from "./ThemeProvider";

function resolve(varName: string): string {
  if (typeof window === "undefined") return "#000";
  const v = getComputedStyle(document.documentElement).getPropertyValue(varName).trim();
  return v || "#000";
}

export function useChartColors() {
  const ctx = useThemeOptional(); // null outside ThemeProvider (e.g. isolated tests)
  const theme = ctx?.theme; // recompute when theme changes
  return useMemo(() => ({
    series: [resolve("--chart-1"), resolve("--chart-2"), resolve("--chart-3"), resolve("--chart-4")],
    grid: resolve("--chart-grid"),
    axis: resolve("--fg-subtle"),
  }), [theme]);
}
