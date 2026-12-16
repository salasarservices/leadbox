export const STATUSES = ["fresh", "allocated", "interested", "closed", "lost"] as const;
export type Status = (typeof STATUSES)[number];

export interface LeadSummary {
  id: string; lead_id: string; lead_date: string;
  company_name: string | null; contact_name: string | null; contact_email: string | null; contact_phone: string | null;
  product_type: string | null; status: Status; allocated_to_name: string | null;
  brokerage_received: string | null; net_premium: string | null; is_archived: boolean; updated_at: string;
}
export interface LeadDetail extends LeadSummary {
  comments: { id: string; body: string; created_by: string | null; created_at: string }[];
  allocations: { seq: number; from_name: string | null; to_name: string | null; edited_by: string | null; edited_at: string | null }[];
  documents: { id: string; file_name: string; mime_type: string; size_bytes: number }[];
}
export interface LeadPage { total: number; items: LeadSummary[] }
