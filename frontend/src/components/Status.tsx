import { cap } from "../format";
export const StatusPill = ({ s }: { s: string }) => <span className={`pill s-${s}`}>{cap(s)}</span>;
