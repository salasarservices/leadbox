import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { AuthProvider, can, useAuth } from "./auth";
import Layout from "./components/Layout";
import AcceptInvite from "./pages/AcceptInvite";
import Account from "./pages/Account";
import Audit from "./pages/Audit";
import Pipeline from "./pages/Pipeline";
import Leads from "./pages/Leads";
import Users from "./pages/Users";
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
              <Route path="/pipeline" element={<Pipeline />} />
              <Route path="/account" element={<Account />} />
              <Route path="/leads" element={<Leads />} />
              <Route path="/archive" element={<Leads archived />} />
            </Route>
            <Route element={<Protected min="admin" />}>
              <Route path="/users" element={<Users />} />
              <Route path="/audit" element={<Audit />} />
            </Route>
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </BrowserRouter>
      </AuthProvider>
    </QueryClientProvider>
  );
}
