// Sub-modal helpers: a panel inside a dialog, over its body and footer
// (see `.sub-modal-layer` in deployer.css). Pages keep the open/closing state
// in their own reactive variables; these helpers only deal with the DOM.

const EXIT_ANIMATIONS = new Set(["sub-modal-lift", "sub-modal-swap-out"]);

// Runs `done` once the panel's exit animation inside `layer` has ended. Waiting
// for animationend, not a fixed timer: the animation can start a few frames
// late and would be cut off half-way. The timeout is only a fallback, and
// reduced motion skips the wait.
export const afterSubModalExit = (layer, done) => {
  if (!layer || window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
    done();
    return;
  }
  let finished = false;
  const finish = () => {
    if (finished) return;
    finished = true;
    layer.removeEventListener("animationend", onEnd);
    done();
  };
  const onEnd = (ev) => {
    if (EXIT_ANIMATIONS.has(ev.animationName)) finish();
  };
  layer.addEventListener("animationend", onEnd);
  window.setTimeout(finish, 600);
};

// Focuses the first field of the open panel inside `root`, once it is rendered.
export const focusSubModal = (root) => {
  window.requestAnimationFrame(() =>
    window.requestAnimationFrame(() => {
      const panel = root?.querySelector(".sub-modal");
      const first = panel?.querySelector(
        ".modal-body input:not([readonly]), .modal-body select, .modal-body textarea, .modal-body button",
      );
      (first || panel)?.focus();
    }),
  );
};

// Esc inside a dialog, handled on keydown: Chrome stops honouring
// preventDefault() on repeated `cancel` events and would close the dialog. An
// open select picker keeps Esc for itself. Returns true when handled.
export const handleDialogEscape = (ev, close) => {
  if (ev.key !== "Escape" || ev.defaultPrevented) return false;
  const t = ev.target;
  if (t instanceof HTMLSelectElement && t.matches(":open")) return false;
  ev.preventDefault();
  close();
  return true;
};

// Suggestion lists inside a sub-modal would be clipped by its scrolling body,
// and its entry animation leaves a transform that also traps `position: fixed`.
// Each list is therefore shown as a manual popover, in the top layer, and
// placed next to its field: below it, or above when there is more room there.
// Installed once per document; lists are found as they are rendered.
const FLOAT_SELECTOR = ".sub-modal .typeahead-list";
const FLOAT_GAP = 4;
const FLOAT_MARGIN = 8;
const FLOAT_MAX = 240;
let floating = null;

const placeList = (list) => {
  const field = list.parentElement?.querySelector("input, textarea");
  if (!field) return;
  const r = field.getBoundingClientRect();
  const below = window.innerHeight - r.bottom - FLOAT_GAP - FLOAT_MARGIN;
  const above = r.top - FLOAT_GAP - FLOAT_MARGIN;
  const wanted = Math.min(FLOAT_MAX, list.scrollHeight);
  list.style.left = `${r.left}px`;
  list.style.width = `${r.width}px`;
  if (below < wanted && above > below) {
    list.style.top = "auto";
    list.style.bottom = `${window.innerHeight - r.top + FLOAT_GAP}px`;
    list.style.maxHeight = `${Math.min(FLOAT_MAX, above)}px`;
  } else {
    list.style.bottom = "auto";
    list.style.top = `${r.bottom + FLOAT_GAP}px`;
    list.style.maxHeight = `${Math.min(FLOAT_MAX, below)}px`;
  }
};

const refreshFloating = () => {
  for (const list of document.querySelectorAll(FLOAT_SELECTOR)) {
    if (!list.hasAttribute("popover")) list.setAttribute("popover", "manual");
    if (!list.matches(":popover-open")) {
      try {
        list.showPopover();
      } catch {
        continue;
      }
    }
    placeList(list);
  }
};

export const floatSubModalLists = () => {
  if (floating || typeof HTMLElement.prototype.showPopover !== "function") return;
  let queued = false;
  const schedule = () => {
    if (queued) return;
    queued = true;
    window.requestAnimationFrame(() => {
      queued = false;
      refreshFloating();
    });
  };
  floating = new MutationObserver(schedule);
  floating.observe(document.body, { childList: true, subtree: true });
  // Scrolling the sub-modal body or resizing moves the field under the list.
  window.addEventListener("scroll", schedule, true);
  window.addEventListener("resize", schedule);
};
