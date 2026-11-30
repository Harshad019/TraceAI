import { useEffect, useRef, useState } from 'react'
import { createOperatorAuthController } from '../services/operatorAuth'

export default function useOperatorAuth() {
  const controllerRef = useRef(null)
  if (!controllerRef.current) controllerRef.current = createOperatorAuthController()
  const controller = controllerRef.current
  const [state, setState] = useState(controller.getState())

  useEffect(() => {
    const unsubscribe = controller.subscribe(setState)
    const onExpired = () => controller.expireSession()
    window.addEventListener('lightrca:auth-expired', onExpired)
    controller.initialize()
    return () => {
      unsubscribe()
      window.removeEventListener('lightrca:auth-expired', onExpired)
    }
  }, [controller])

  return {
    ...state,
    retry: () => controller.initialize(),
    signIn: (password) => controller.signIn(password),
    signOut: () => controller.signOut(),
  }
}
