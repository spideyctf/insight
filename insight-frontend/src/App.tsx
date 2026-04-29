import React, { useState } from "react";
import { animate, AnimatePresence, motion } from "framer-motion";
import { DashboardPage } from "./pages/DashboardPage";
import { LogsPage } from "./pages/LogsPage";
import { AlertsPage } from "./pages/AlertsPage";
import { DevicesPage } from "./pages/DevicesPage";
import { SettingsPage } from "./pages/SettingsPage";

const pageVariants = {
  initial: { opacity: 0, x: 20 },
  animate: { opacity: 1, x: 0 },
  exit: { opacity: 0, x: -20 },
};

const PageWrapper = ({ children }: { children: React.ReactNode }) => (
  <motion.div
    variants={pageVariants}
    initial="initial"
    animate="animate"
    exit="exit"
    transition={{ duration: 0.4, ease: [0.22, 1, 0.36, 1] }}
    className="w-full h-full"
  >
    {children}
  </motion.div>
);

function App() {
  const [currentPage, setCurrentPage] = useState("dashboard");

  const renderPage = () => {
    switch (currentPage) {
      case "dashboard":
        return (
          <DashboardPage
            key="dashboard"
            currentPage={currentPage}
            onPageChange={setCurrentPage}
          />
        );
      case "logs":
        return (
          <LogsPage
            key="logs"
            currentPage={currentPage}
            onPageChange={setCurrentPage}
          />
        );
      case "alerts":
        return (
          <AlertsPage
            key="alerts"
            currentPage={currentPage}
            onPageChange={setCurrentPage}
          />
        );
      case "devices":
        return (
          <DevicesPage
            key="devices"
            currentPage={currentPage}
            onPageChange={setCurrentPage}
          />
        );
      case "settings":
        return (
          <SettingsPage
            key="settings"
            currentPage={currentPage}
            onPageChange={setCurrentPage}
          />
        );
      default:
        return (
          <DashboardPage
            key="dashboard-default"
            currentPage={currentPage}
            onPageChange={setCurrentPage}
          />
        );
    }
  };

  return <AnimatePresence mode="wait">{renderPage()}</AnimatePresence>;
}

export default App;
