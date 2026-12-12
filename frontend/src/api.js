const API = import.meta.env.VITE_API_URL ?? "http://localhost:8000";

async function request(path, options) {
  const res = await fetch(API + path, options);
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.detail || `Request failed (${res.status})`);
  }
  return res.json();
}

const post = (path, data) =>
  request(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(data),
  });

export const api = {
  targets: () => request("/targets"),
  addTarget: (data) => post("/targets", data),
  scans: (targetId) => request(`/scans?target_id=${targetId}`),
  startScan: (target_id, tool) => post("/scans", { target_id, tool }),
  summary: (targetId) => request(`/targets/${targetId}/summary`),
  schedules: () => request("/schedules"),
  addSchedule: (data) => post("/schedules", data),
  deleteSchedule: (id) => request(`/schedules/${id}`, { method: "DELETE" }),
  reportUrl: (targetId) => `${API}/targets/${targetId}/report.pdf`,
};
