const REACT_FRAGMENT_TYPE = Symbol.for('react.fragment')
const REACT_TRANSITIONAL_ELEMENT_TYPE = Symbol.for('react.transitional.element')
const REACT_LEGACY_ELEMENT_TYPE = Symbol.for('react.element')

/**
 * Minimal shim for `react-is` `isFragment`, required by Recharts v3 when the
 * optional `react-is` peer package is not installed in the workspace.
 */
export function isFragment(object: unknown): boolean {
  if (typeof object !== 'object' || object === null) {
    return false
  }
  const candidate = object as { $$typeof?: symbol; type?: symbol }
  return (
    (candidate.$$typeof === REACT_TRANSITIONAL_ELEMENT_TYPE ||
      candidate.$$typeof === REACT_LEGACY_ELEMENT_TYPE) &&
    candidate.type === REACT_FRAGMENT_TYPE
  )
}
