/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        ag: {
          rail: 'rgb(var(--ag-rail) / <alpha-value>)',
          bg: 'rgb(var(--ag-bg) / <alpha-value>)',
          sidebar: 'rgb(var(--ag-sidebar) / <alpha-value>)',
          panel: 'rgb(var(--ag-panel) / <alpha-value>)',
          elevated: 'rgb(var(--ag-elevated) / <alpha-value>)',
          hover: 'rgb(var(--ag-hover) / <alpha-value>)',
          input: 'rgb(var(--ag-input) / <alpha-value>)',
          border: 'rgb(var(--ag-border) / <alpha-value>)',
          borderStrong: 'rgb(var(--ag-border-strong) / <alpha-value>)',
          accent: 'rgb(var(--ag-accent) / <alpha-value>)',
          text: 'rgb(var(--ag-text) / <alpha-value>)',
          muted: 'rgb(var(--ag-muted) / <alpha-value>)',
          subtle: 'rgb(var(--ag-subtle) / <alpha-value>)',
        },
      },
      fontFamily: {
        sans: ['"Segoe UI Variable"', '"Segoe UI"', '"PingFang SC"', '"Microsoft YaHei"', 'system-ui', 'sans-serif'],
        mono: ['"Cascadia Mono"', '"JetBrains Mono"', 'Consolas', 'monospace'],
      },
      boxShadow: {
        ag: 'var(--ag-shadow)',
        glow: 'var(--ag-glow)',
      },
    },
  },
  plugins: [],
}
