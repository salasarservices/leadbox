import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { AuthProvider, can, useAuth } from "./auth";
import Layout from "./components/Layout";
import AcceptInvite from "./pages/AcceptInvite";
import ComingSoon from "./pages/ComingSoon";
import Leads from "./pages/Leads";
import Dashboard from "./pages/Dashboard";
import Enrol from "./pages/Enrol";
import Login from "./pages/Login";
import type { Role } from "./api";

const client = new QueryClient({ defaultOptions: { queries: { retry: 1, refetchOnWindowFocus: false, staleTime: 30_000 } } });

function Protected({ min = "viewer" }: { min?: Role }) {
  const { user, loading } = useAuth();
  if (loading) return <div className="auth-wrap" role="status">Loading…</div>;
  if (!user) return <Navigate to="/login" replace />;
  if (!can(user, min)) return <Navigate to="/" replace />;
  return <Layout />;
}

export default function App() {
  return (
    <QueryClientProvider client={client}>
      <AuthProvider>
        <BrowserRouter>
          <Routes>
            <Route path="/login" element={<Login />} />
            <Route path="/accept-invite" element={<AcceptInvite />} />
            <Route path="/enrol" element={<Enrol />} />
            <Route element={<Protected />}>
              <Route path="/" element={<Dashboard />} />
              <Route path="/pipeline" element={<ComingSoon title="Pipeline" />} />
              <Route path="/leads" element={<Leads />} />
              <Route path="/archive" element={<ComingSoon title="Archive" />} />
            </Route>
            <Route element={<Protected min="admin" />}>
              <Route path="/users" element={<ComingSoon title="Users & roles" />} />
              <Route path="/audit" element={<ComingSoon title="Audit log" />} />
            </Route>
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </BrowserRouter>
      </AuthProvider>
    </QueryClientProvider>
  );
}
