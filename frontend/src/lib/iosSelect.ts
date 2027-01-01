/** On iOS a Select without search never takes focus (see `.is-ios` in
 *  styles/controls.css). Focus used to be what took the caret out of the field
 *  typed in before, and the keyboard down with it: without this the list would
 *  open underneath the keyboard. */
export function leaveFieldOnSelectTap() {
  if (!document.documentElement.classList.contains('is-ios')) return;
  // `mousedown`, not `pointerdown`: iOS sends it for a tap but not for a scroll
  // that happens to start on a Select. Capture, to be ahead of the Select's own.
  document.addEventListener(
    'mousedown',
    (e) => {
      const select = e.target instanceof Element && e.target.closest('.ant-select');
      if (!select || !select.querySelector('.ant-select-input[readonly]')) return;
      if (document.activeElement instanceof HTMLElement) document.activeElement.blur();
    },
    true,
  );
}
