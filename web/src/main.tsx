import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import RoutePage from './RoutePage'
import { resolvePage } from './routes'
import './styles.css'

const page = resolvePage(window.location.pathname)

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <RoutePage page={page} />
  </StrictMode>,
)
