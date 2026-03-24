import React, { useState } from "react";
import { DashboardPage } from "./pages/DashboardPage";
import { LogsPage } from "./pages/LogsPage";
import { AlertsPage } from "./pages/AlertsPage";
import { DevicesPage } from "./pages/DevicesPage";
import { SettingsPage } from "./pages/SettingsPage";

function App() {
  const [currentPage, setCurrentPage] = useState("dashboard");

  const renderPage = () => {
    switch (currentPage) {
      case "dashboard":
        return (
          <DashboardPage
            currentPage={currentPage}
            onPageChange={setCurrentPage}
          />
        );
      case "logs":
        return (
          <LogsPage
            currentPage={currentPage}
            onPageChange={setCurrentPage}
          />
        );
      case "alerts":
        return (
          <AlertsPage
            currentPage={currentPage}
            onPageChange={setCurrentPage}
          />
        );
      case "devices":
        return (
          <DevicesPage
            currentPage={currentPage}
            onPageChange={setCurrentPage}
          />
        );
      case "settings":
        return (
          <SettingsPage
            currentPage={currentPage}
            onPageChange={setCurrentPage}
          />
        );
      default:
        return (
          <DashboardPage
            currentPage={currentPage}
            onPageChange={setCurrentPage}
          />
        );
    }
  };

  return <>{renderPage()}</>;
}

export default App;
