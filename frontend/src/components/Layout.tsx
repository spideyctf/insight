/**
 * Main Layout Component
 */

import React, { useState } from 'react';
import { Sidebar, Topbar } from '../components';

interface LayoutProps {
  children: React.ReactNode;
  alertCount?: number;
}

const Layout: React.FC<LayoutProps> = ({ children, alertCount = 0 }) => {
  const [sidebarOpen, setSidebarOpen] = useState(true);

  return (
    <div className="flex h-screen bg-slate-950">
      {/* Sidebar */}
      <Sidebar isOpen={sidebarOpen} alertCount={alertCount} />

      {/* Main Content */}
      <div className="flex flex-col flex-1 overflow-hidden">
        {/* Topbar */}
        <Topbar sidebarOpen={sidebarOpen} setBarsOpen={setSidebarOpen} />

        {/* Content Area */}
        <main className="flex-1 overflow-auto bg-slate-950">
          {children}
        </main>
      </div>
    </div>
  );
};

export default Layout;
