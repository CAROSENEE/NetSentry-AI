/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,jsx}'],
  theme: {
    extend: {
      colors: {
        ink: { 950: '#05090D', 900: '#080D12', 800: '#0D1520', 700: '#131E2B', 600: '#1C2A3A' },
        neon: { DEFAULT: '#59FFB4', dim: '#2FCB8A' },
        cyan2: '#4DD8E8',
        sev: { critical: '#FF4D6D', high: '#FF8A4C', medium: '#FFC247', low: '#4DD8E8' },
        warn: '#FFC247',
        danger: '#FF4D6D',
        muted: '#8394A8',
      },
      fontFamily: {
        sans: ['Outfit', 'ui-sans-serif', 'system-ui', 'Segoe UI', 'sans-serif'],
        mono: ['"JetBrains Mono"', 'ui-monospace', 'SFMono-Regular', 'Menlo', 'monospace'],
      },
    },
  },
  plugins: [],
}
