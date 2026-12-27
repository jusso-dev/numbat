import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import App from './App'
import { SignInConfirmed } from './components/ConfirmSignIn'
import './index.css'

/** Set in the small window in which somebody confirms their sign-in. */
const confirmed = new URLSearchParams(window.location.search).get('confirmed')

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    {confirmed ? <SignInConfirmed result={confirmed} /> : <App />}
  </StrictMode>,
)
