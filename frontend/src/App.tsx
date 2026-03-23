/**
 * Main App Component with Routing
 */

import React from 'react';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import LogsPage from './pages/LogsPage';

// To be implemented:
// import DashboardPage from './pages/DashboardPage';
// import AlertsPage from './pages/AlertsPage';
// import DevicesPage from './pages/DevicesPage';

const App: React.FC = () => {
  return (
    <BrowserRouter>
      <Routes>
        {/* Main Pages */}
        <Route path="/logs" element={<LogsPage />} />
        {/* <Route path="/dashboard" element={<DashboardPage />} />
        <Route path="/alerts" element={<AlertsPage />} />
        <Route path="/devices" element={<DevicesPage />} /> */}

        {/* Redirect root to logs */}
        <Route path="/" element={<Navigate to="/logs" replace />} />
      </Routes>
    </BrowserRouter>
  );
};

export default App;
