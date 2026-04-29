import React, { useState } from "react";
import {
  LayoutDashboard,
  FileText,
  AlertTriangle,
  Cpu,
  Settings,
  Menu,
  X,
  ChevronRight,
} from "lucide-react";
import { motion } from "framer-motion";

interface NavItem {
  id: string;
  label: string;
  icon: React.ReactNode;
  badge?: number;
  href: string;
}

interface SidebarProps {
  currentPage: string;
  onPageChange: (page: string) => void;
}

export const Sidebar: React.FC<SidebarProps> = ({ currentPage, onPageChange }) => {
  const [isOpen, setIsOpen] = useState(true);

  const navItems: NavItem[] = [
    {
      id: "dashboard",
      label: "Dashboard",
      icon: <LayoutDashboard className="w-5 h-5" />,
      href: "/dashboard",
    },
    {
      id: "logs",
      label: "Logs",
      icon: <FileText className="w-5 h-5" />,
      href: "/logs",
    },
    {
      id: "alerts",
      label: "Alerts",
      icon: <AlertTriangle className="w-5 h-5" />,
      href: "/alerts",
    },
    {
      id: "devices",
      label: "Devices",
      icon: <Cpu className="w-5 h-5" />,
      href: "/devices",
    },
    {
      id: "settings",
      label: "Settings",
      icon: <Settings className="w-5 h-5" />,
      href: "/settings",
    },
  ];

  return (
    <>
      {/* Mobile toggle */}
      <button
        onClick={() => setIsOpen(!isOpen)}
        className="fixed top-4 left-4 z-50 lg:hidden p-2 hover:bg-slate-800 rounded-lg transition-colors"
      >
        {isOpen ? <X className="w-6 h-6" /> : <Menu className="w-6 h-6" />}
      </button>

      {/* Sidebar */}
      <aside
        className={`fixed left-0 top-0 h-full bg-matte-black border-r border-matte-silver-muted/30 transition-all duration-300 z-40 ${
          isOpen ? "w-64" : "w-20"
        } lg:w-64`}
      >
        {/* Logo */}
        <div className="h-20 px-6 flex items-center border-b border-matte-silver-muted/20">
          <div className={`flex items-center gap-3 ${!isOpen && "lg:gap-0"}`}>
            <div className="w-9 h-9 border border-matte-silver rounded flex items-center justify-center bg-matte-dark">
              <span className="text-matte-silver font-medium text-xs tracking-tighter">XAI</span>
            </div>
            <span className={`font-medium text-matte-white tracking-widest uppercase text-sm hidden lg:inline ${!isOpen && "lg:hidden"}`}>
              InSight
            </span>
          </div>
        </div>

        {/* Navigation */}
        <nav className="mt-8 space-y-1.5 px-4">
          {navItems.map((item) => (
            <button
              key={item.id}
              onClick={() => onPageChange(item.id)}
              className={`w-full flex items-center gap-3 px-4 py-3.5 rounded transition-all duration-300 group relative overflow-hidden ${
                currentPage === item.id
                  ? "text-matte-white"
                  : "text-matte-silver-muted hover:text-matte-silver"
              }`}
              title={!isOpen ? item.label : undefined}
            >
              {currentPage === item.id && (
                <motion.div
                  layoutId="activeNav"
                  className="absolute inset-0 bg-matte-dark border-l-2 border-matte-silver -z-10"
                  transition={{ type: "spring", stiffness: 300, damping: 30 }}
                />
              )}
              <div className={`relative z-10 flex items-center gap-3 transition-transform duration-300 ${currentPage === item.id ? "translate-x-1" : ""}`}>
                {item.icon}
                <span className={`font-medium text-[13px] tracking-wide ${!isOpen ? "invisible lg:visible" : ""}`}>
                  {item.label}
                </span>
              </div>
            </button>
          ))}
        </nav>

        {/* Footer */}
        <div className={`absolute bottom-0 left-0 right-0 p-6 border-t border-matte-silver-muted/10 bg-matte-black ${!isOpen && "lg:hidden"}`}>
          <div className="space-y-2">
            <div className="flex items-center gap-2">
              <div className="w-1.5 h-1.5 rounded-full bg-emerald-500 shadow-[0_0_8px_rgba(16,185,129,0.5)]" />
              <p className="text-[10px] text-matte-silver uppercase tracking-[0.2em] font-light">Engine Active</p>
            </div>
            <p className="text-[9px] text-matte-silver-muted uppercase tracking-[0.1em]">InSight XAI v1.0.4</p>
          </div>
        </div>
      </aside>

      {/* Sidebar spacer */}
      <div className={`${isOpen ? "w-64" : "w-20"} lg:w-64 flex-shrink-0 transition-all duration-300`} />
    </>
  );
};
