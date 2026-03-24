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
        className={`fixed left-0 top-0 h-full bg-black-900 border-r border-gray-800 transition-all duration-300 z-40 ${
          isOpen ? "w-64" : "w-20"
        } lg:w-64`}
      >
        {/* Logo */}
        <div className="h-16 px-6 flex items-center border-b border-gray-800">
          <div className={`flex items-center gap-2 ${!isOpen && "lg:gap-0"}`}>
            <div className="w-8 h-8 bg-gradient-to-br from-cyan-400 to-purple-500 rounded-lg flex items-center justify-center shadow-lg shadow-cyan-500/50">
              <span className="text-black font-bold text-sm">XAI</span>
            </div>
            <span className={`font-bold text-cyan-400 hidden lg:inline ${!isOpen && "lg:hidden"}`}>
              InSight
            </span>
          </div>
        </div>

        {/* Navigation */}
        <nav className="mt-6 space-y-2 px-3">
          {navItems.map((item) => (
            <button
              key={item.id}
              onClick={() => onPageChange(item.id)}
              className={`w-full flex items-center gap-3 px-4 py-3 rounded-lg transition-all duration-200 group relative ${
                currentPage === item.id
                  ? "bg-cyan-500/20 text-cyan-400 border border-cyan-500/50 shadow-lg shadow-cyan-500/30"
                  : "text-slate-400 hover:bg-black-700 hover:text-cyan-300"
              }`}
              title={!isOpen ? item.label : undefined}
            >
              <span className="flex-shrink-0">{item.icon}</span>
              <span className={`flex-1 text-sm font-medium text-left ${!isOpen && "lg:hidden"}`}>
                {item.label}
              </span>
              {item.badge && (
                <span
                  className={`flex-shrink-0 bg-red-500/80 text-white text-xs font-bold px-2 py-1 rounded-full ${
                    !isOpen && "lg:hidden"
                  }`}
                >
                  {item.badge}
                </span>
              )}
              {currentPage === item.id && !isOpen && (
                <ChevronRight className="absolute right-0 w-4 h-4 text-cyan-400" />
              )}
            </button>
          ))}
        </nav>

        {/* Footer */}
        <div className={`absolute bottom-0 left-0 right-0 p-4 border-t border-gray-800 bg-black-900 ${!isOpen && "lg:hidden"}`}>
          <div className={`text-xs text-cyan-400/70 ${!isOpen && "lg:hidden"}`}>
            <p>InSight XAI v1.0</p>
            <p className="mt-1">Insider Threat Detection</p>
          </div>
        </div>
      </aside>

      {/* Sidebar spacer */}
      <div className={`${isOpen ? "w-64" : "w-20"} lg:w-64 flex-shrink-0 transition-all duration-300`} />
    </>
  );
};
