import { createContext } from 'react'

/** Lets a graph node ask the page to open the full sequence of its agent. */
export const ThinkingContext = createContext<(agent: string) => void>(() => {})
