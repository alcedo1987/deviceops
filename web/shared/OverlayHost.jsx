import React, { createContext, useCallback, useContext, useId, useLayoutEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { X } from "lucide-react";
import "./shared.css";

const OverlayContext = createContext(null);

export function OverlayHost({ children }) {
  const [stack, setStack] = useState([]);
  const register = useCallback(id => {
    setStack(current => [...current, id]);
    return () => setStack(current => current.filter(entry => entry !== id));
  }, []);
  const active = stack.at(-1);
  const context = useMemo(() => ({ register, active }), [register, active]);

  useLayoutEffect(() => {
    if (!active) return;
    const original = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    return () => { document.body.style.overflow = original; };
  }, [Boolean(active)]);

  return <OverlayContext.Provider value={context}>{children}</OverlayContext.Provider>;
}

export function useOverlayActive() {
  return Boolean(useContext(OverlayContext)?.active);
}

export function Overlay({ open, onClose, title, subtitle, label, kind = "dialog", initialFocusRef, preventOutside = false, className = "", children }) {
  const dialog = useRef(null);
  const closeButton = useRef(null);
  const id = useId();
  const { register, active } = useContext(OverlayContext) ?? {};

  useLayoutEffect(() => {
    if (!open || !dialog.current) return;
    const element = dialog.current;
    const opener = document.activeElement;
    element.showModal();
    const requested = initialFocusRef?.current;
    (element.contains(requested) ? requested : closeButton.current)?.focus();
    const unregister = register?.(id);

    return () => {
      element.close();
      unregister?.();
      if (opener?.isConnected) opener.focus?.({ preventScroll: true });
    };
  }, [open, id, initialFocusRef, register]);

  if (!open) return null;
  const variant = kind === "drawer" || kind === "right-drawer" ? kind : "dialog";
  const description = title && subtitle ? id + "-description" : undefined;
  return createPortal(<dialog
    ref={dialog}
    className={`shared-overlay shared-overlay--${variant} ${className}`}
    aria-labelledby={title ? id : undefined}
    aria-label={title ? undefined : label}
    aria-describedby={description}
    onCancel={event => {
      event.preventDefault();
      if (!active || active === id) onClose();
    }}
    onClick={event => {
      if (preventOutside || event.target !== event.currentTarget || active && active !== id) return;
      const bounds = event.currentTarget.getBoundingClientRect();
      if (event.clientX < bounds.left || event.clientX > bounds.right || event.clientY < bounds.top || event.clientY > bounds.bottom) onClose();
    }}
  >
    <header className="shared-overlay-heading">
      {description ? <div><h2 id={id}>{title}</h2><p id={description}>{subtitle}</p></div> : title && <h2 id={id}>{title}</h2>}
      <button ref={closeButton} type="button" className="shared-icon-button" onClick={onClose} aria-label="关闭">
        <X size={20} aria-hidden="true"/>
      </button>
    </header>
    <div className="shared-overlay-content">{children}</div>
  </dialog>, document.body);
}
