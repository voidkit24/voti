/** Props every dashboard widget receives from its grid tile. */
export interface WidgetProps {
  /** Incremented by the tile's refresh button; widgets refetch when it changes. */
  refreshToken: number;
  /** Opens the Cmd+K triage dossier for an IOC. */
  onInvestigate: (ioc: string) => void;
}
