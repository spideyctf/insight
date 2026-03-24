import React from "react";
import { Sidebar } from "./Sidebar";
import { Topbar, TopbarFilters } from "./Topbar";

interface LayoutProps {
  children: React.ReactNode;
  currentPage: string;
  onPageChange: (page: string) => void;
  onFilterChange?: (filters: TopbarFilters) => void;
  notificationCount?: number;
}

export const Layout: React.FC<LayoutProps> = ({
  children,
  currentPage,
  onPageChange,
  onFilterChange,
  notificationCount,
}) => {
  return (
    <div className="flex min-h-screen bg-black-950">
      {/* Fixed Sidebar - not scrollable with content */}
      <Sidebar currentPage={currentPage} onPageChange={onPageChange} />

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col">
        {/* Fixed Topbar */}
        <Topbar onFilterChange={onFilterChange} notificationCount={notificationCount} />

        {/* Scrollable Content */}
        <main className="flex-1 overflow-y-auto">
          <div className="p-6">{children}</div>
        </main>
      </div>
    </div>
  );
};
