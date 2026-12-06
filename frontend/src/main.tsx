import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import { blockCopying } from './copyProtection'

blockCopying()
import App from './App.tsx'

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
