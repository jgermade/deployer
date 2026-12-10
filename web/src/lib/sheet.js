// Bottom-sheet gesture for <dialog class="modal-dialog"> on mobile.
//
// On narrow screens dialogs open from the bottom as sheets. Dragging the
// handle or the header down moves the sheet with the finger; releasing past
// a distance or with a fast flick asks to close it, otherwise it springs back.
// `requestClose(dialog)` decides whether it really closes (it may refuse, e.g.
// while saving or when unsaved changes need a decision first).

const MOBILE = "(max-width: 639.98px)";
const INTERACTIVE = "button, a, input, select, textarea, label, [role='tab']";

export function startSheetDrag(ev, requestClose) {
  if (!window.matchMedia(MOBILE).matches) return;
  if (ev.pointerType === "mouse" && ev.button !== 0) return;
  if (ev.target instanceof Element && ev.target.closest(INTERACTIVE)) return;
  const dlg = ev.currentTarget instanceof Element ? ev.currentTarget.closest("dialog") : null;
  if (!dlg || !dlg.open) return;

  const startY = ev.clientY;
  const startT = performance.now();
  let dy = 0;
  dlg.classList.add("is-dragging");

  const move = (e) => {
    dy = Math.max(0, e.clientY - startY);
    dlg.style.transform = `translateY(${dy}px)`;
  };
  const end = () => {
    window.removeEventListener("pointermove", move);
    window.removeEventListener("pointerup", end);
    window.removeEventListener("pointercancel", end);
    dlg.classList.remove("is-dragging");
    const velocity = dy / Math.max(1, performance.now() - startT); // px per ms
    const farEnough = dy > Math.min(160, dlg.offsetHeight * 0.3);
    const flicked = velocity > 0.6 && dy > 40;
    dlg.style.transform = "";
    if (farEnough || flicked) requestClose(dlg);
  };

  window.addEventListener("pointermove", move, { passive: true });
  window.addEventListener("pointerup", end);
  window.addEventListener("pointercancel", end);
}
