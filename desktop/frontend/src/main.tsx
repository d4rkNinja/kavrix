import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import './features/appearance/fonts.css'
import App from './App.tsx'
import { AppearanceProvider } from './features/appearance/provider.tsx'

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <AppearanceProvider>
      <App />
    </AppearanceProvider>
  </StrictMode>,
)
