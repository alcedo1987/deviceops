import React, { useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { Check, ChevronDown } from "lucide-react";
import "./round-select.css";

export const selectOptions = labels => Object.entries(labels).map(([value, label]) => ({ value, label }));

export function RoundSelect({
  id, label, labelledBy, describedBy, value, defaultValue, options, onChange, name,
  required = false, disabled = false, className = "", placeholder = "请选择",
}) {
  const uid = useId();
  const triggerID = id ?? `${uid}-trigger`;
  const listID = `${uid}-options`;
  const errorID = `${uid}-error`;
  const [localValue, setLocalValue] = useState(() => String(defaultValue ?? options.find(option => !option.disabled)?.value ?? ""));
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(-1);
  const [invalid, setInvalid] = useState(false);
  const root = useRef(null);
  const trigger = useRef(null);
  const list = useRef(null);
  const typeahead = useRef({ time: 0, text: "" });
  const current = String(value ?? localValue);
  const selected = options.findIndex(option => String(option.value) === current);
  const enabled = options.map((option, index) => option.disabled ? -1 : index).filter(index => index !== -1);
  const unavailable = disabled || enabled.length === 0;
  const expanded = open && !unavailable;
  const activeOption = expanded && enabled.includes(active) ? active : -1;
  const optionID = index => `${listID}-${index}`;
  const message = invalid && required && !current ? "请选择一项。" : "";

  useLayoutEffect(() => {
    if (!expanded) return;
    const menu = list.current;
    const button = trigger.current;
    const topLayer = typeof menu.showPopover === "function";
    if (topLayer) menu.showPopover();

    function position() {
      const bounds = button.getBoundingClientRect();
      const width = document.documentElement.clientWidth;
      const height = window.innerHeight;
      const below = height - bounds.bottom - 12;
      const above = bounds.top - 12;
      const prefersAbove = below < Math.min(menu.scrollHeight, 240) && above > below;
      const maxHeight = Math.max(48, Math.min(280, prefersAbove ? above : below));
      menu.style.maxHeight = `${maxHeight}px`;
      if (!topLayer) {
        menu.dataset.above = prefersAbove ? "true" : "false";
        return;
      }
      const menuWidth = Math.min(width - 16, Math.max(bounds.width, 122));
      const left = Math.min(Math.max(8, bounds.left), width - menuWidth - 8);
      menu.style.width = `${menuWidth}px`;
      menu.style.left = `${left}px`;
      menu.style.top = prefersAbove ? "auto" : `${bounds.bottom + 4}px`;
      menu.style.bottom = prefersAbove ? `${height - bounds.top + 4}px` : "auto";
    }

    function dismissOutside(event) {
      if (!root.current?.contains(event.target)) setOpen(false);
    }

    function onScroll(event) {
      if (!menu.contains(event.target instanceof Node ? event.target : null)) position();
    }

    position();
    document.addEventListener("pointerdown", dismissOutside, true);
    window.addEventListener("scroll", onScroll, true);
    window.addEventListener("resize", position);
    return () => {
      document.removeEventListener("pointerdown", dismissOutside, true);
      window.removeEventListener("scroll", onScroll, true);
      window.removeEventListener("resize", position);
      if (topLayer && menu.matches(":popover-open")) menu.hidePopover();
    };
  }, [expanded]);

  useLayoutEffect(() => {
    if (activeOption < 0) return;
    const menu = list.current;
    const option = menu.children[activeOption];
    const start = option.offsetTop;
    if (start < menu.scrollTop) menu.scrollTop = start;
    const end = start + option.offsetHeight;
    if (end > menu.scrollTop + menu.clientHeight) menu.scrollTop = end - menu.clientHeight;
  }, [activeOption]);

  useEffect(() => {
    const form = trigger.current?.form;
    if (!form || value !== undefined) return;
    function reset() {
      setLocalValue(String(defaultValue ?? options.find(option => !option.disabled)?.value ?? ""));
      setInvalid(false);
      setOpen(false);
    }
    form.addEventListener("reset", reset);
    return () => form.removeEventListener("reset", reset);
  }, [defaultValue, options, value]);

  function pick(index) {
    if (!enabled.includes(index)) return;
    const next = String(options[index].value);
    if (value === undefined) setLocalValue(next);
    if (next !== current) onChange?.(next);
    setInvalid(false);
    setOpen(false);
  }

  function show(index) {
    typeahead.current = { time: 0, text: "" };
    setActive(index);
    setOpen(true);
  }

  function keyDown(event) {
    const { key } = event;
    if (key === "Tab") { setOpen(false); return; }
    if (key === "Escape" && expanded) { event.preventDefault(); event.stopPropagation(); setOpen(false); return; }
    if (key === "Enter" || key === " ") {
      event.preventDefault();
      if (expanded) pick(activeOption);
      else show(enabled.includes(selected) ? selected : enabled[0]);
      return;
    }
    if (["ArrowDown", "ArrowUp", "Home", "End", "PageUp", "PageDown"].includes(key)) {
      event.preventDefault();
      const last = enabled.length - 1;
      if (!expanded) { show(key === "End" ? enabled[last] : key === "Home" || !enabled.includes(selected) ? enabled[0] : selected); return; }
      const step = { ArrowDown: 1, ArrowUp: -1, PageDown: 10, PageUp: -10 }[key] ?? 0;
      const index = key === "Home" ? 0 : key === "End" ? last : Math.min(last, Math.max(0, enabled.indexOf(activeOption) + step));
      setActive(enabled[index]);
      return;
    }
    if (key.length !== 1 || event.ctrlKey || event.metaKey || event.altKey) return;
    event.preventDefault();
    const now = performance.now();
    const letter = key.toLocaleLowerCase();
    const prefix = now - typeahead.current.time > 500 || !expanded ? letter : typeahead.current.text + letter;
    if (!expanded) show(enabled.includes(selected) ? selected : enabled[0]);
    typeahead.current = { time: now, text: prefix };
    const pivot = enabled.indexOf(expanded ? activeOption : selected) + 1;
    const start = prefix.length === 1 ? pivot : Math.max(0, pivot - 1);
    const ordered = [...enabled.slice(start), ...enabled.slice(0, start)];
    const match = ordered.find(index => String(options[index].label).toLocaleLowerCase().startsWith(prefix));
    if (match !== undefined) setActive(match);
  }

  return <span className={className ? `round-select ${className}` : "round-select"} ref={root}>
    <button id={triggerID} type="button" ref={trigger} className="round-select-trigger" role="combobox" data-value={current}
      aria-label={label} aria-labelledby={labelledBy} aria-describedby={[describedBy, message && errorID].filter(Boolean).join(" ") || undefined}
      aria-haspopup="listbox" aria-expanded={expanded} aria-controls={expanded ? listID : undefined}
      aria-activedescendant={activeOption === -1 ? undefined : optionID(activeOption)}
      aria-required={required || undefined} aria-invalid={!!message || undefined} disabled={unavailable}
      onKeyDown={keyDown} onBlur={() => setOpen(false)}
      onClick={() => expanded ? setOpen(false) : show(enabled.includes(selected) ? selected : enabled[0])}>
      <span className="round-select-value">{options[selected]?.label ?? placeholder}</span>
      <ChevronDown size={14} aria-hidden="true"/>
    </button>
    {(name || required) && <input type={required ? "text" : "hidden"} name={name} value={current}
      className="round-select-form-value" required={required} disabled={unavailable} tabIndex={-1} aria-hidden="true"
      onChange={() => {}} onInvalid={event => { event.preventDefault(); setInvalid(true); trigger.current?.focus(); }}/>}
    {message && <small id={errorID} role="alert" className="round-select-error">{message}</small>}
    {expanded && <span id={listID} ref={list} role="listbox" aria-labelledby={triggerID}
      className="round-select-list" popover="manual" onMouseDown={event => event.preventDefault()}>
      {options.map((option, index) => <span key={String(option.value)} id={optionID(index)} role="option"
        data-value={String(option.value)} data-active={activeOption === index || undefined}
        aria-selected={index === selected} aria-disabled={option.disabled || undefined} onClick={event => {
          event.preventDefault();
          pick(index);
        }}>
        <span>{option.label}</span>{index === selected && <Check size={14} aria-hidden="true"/>}
      </span>)}
    </span>}
  </span>;
}
