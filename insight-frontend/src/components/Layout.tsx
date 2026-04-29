import React from "react";
import { Sidebar } from "./Sidebar";
import { Topbar, TopbarFilters } from "./Topbar";
import { motion } from "framer-motion";

interface LayoutProps {
  children: React.ReactNode;
  currentPage: string;
  onPageChange: (page: string) => void;
  onFilterChange?: (filters: TopbarFilters) => void;
  notificationCount?: number;
}

const contentVariants = {
  initial: { opacity: 0, y: 10 },
  animate: { opacity: 1, y: 0 },
  exit: { opacity: 0, y: -10 },
};

export const Layout: React.FC<LayoutProps> = ({
  children,
  currentPage,
  onPageChange,
  onFilterChange,
  notificationCount,
}) => {
  return (
    <div className="flex min-h-screen bg-matte-black text-matte-white selection:bg-matte-silver/30">
      {/* Fixed Sidebar - not scrollable with content */}
      <Sidebar currentPage={currentPage} onPageChange={onPageChange} />

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col">
        {/* Fixed Topbar */}
        <Topbar onFilterChange={onFilterChange} notificationCount={notificationCount} />

        {/* Scrollable Content */}
        <main className="flex-1 overflow-y-auto">
          <motion.div 
            variants={contentVariants}
            initial="initial"
            animate="animate"
            exit="exit"
            transition={{ duration: 0.5, ease: [0.22, 1, 0.36, 1] }}
            className="p-8 max-w-[1600px] mx-auto w-full"
          >
            {children}
          </motion.div>
        </main>
      </div>
    </div>
  );
};
