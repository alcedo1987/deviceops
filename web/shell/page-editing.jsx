import { createContext, useContext, useLayoutEffect } from "react";

export const PageEditingContext = createContext(null);

export function usePageEditing(editing, dirty = false) {
  const register = useContext(PageEditingContext);
  useLayoutEffect(() => (editing || dirty) ? register?.({ dirty }) : undefined, [register, editing, dirty]);
}
