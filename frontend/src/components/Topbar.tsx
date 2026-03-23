/**
 * Topbar Component with Search and Filters
 */

import React, { useState } from 'react';

interface TopbarProps {
  onSearch?: (query: string) => void;
  onFilter?: (filters: any) => void;
  sidebarOpen?: boolean;
  setBarsOpen?: (open: boolean) => void;
}

const Topbar: React.FC<TopbarProps> = ({
  onSearch,
  onFilter,
  sidebarOpen = true,
  setBarsOpen,
}) => {
  const [searchQuery, setSearchQuery] = useState('');
  const [showFilterDropdown, setShowFilterDropdown] = useState(false);

  const handleSearch = (e: React.ChangeEvent<HTMLInputElement>) => {
    const value = e.target.value;
    setSearchQuery(value);
    onSearch?.(value);
  };

  const handleClearSearch = () => {
    setSearchQuery('');
    onSearch?.('');
  };

  return (
    <header className="sticky top-0 z-40 bg-slate-900 border-b border-slate-800">
      <div className="px-6 py-4 flex items-center justify-between gap-4">
        {/* Left: Sidebar Toggle + Search */}
        <div className="flex items-center gap-4 flex-1">
          <button
            onClick={() => setBarsOpen?.(!sidebarOpen)}
            className="p-2 hover:bg-slate-800 rounded-lg text-slate-300 hover:text-white transition-colors"
            title="Toggle sidebar"
          >
            <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M4 6h16M4 12h16M4 18h16" />
            </svg>
          </button>

          {/* Search Bar */}
          <div className="relative flex-1 max-w-md">
            <svg
              className="absolute left-3 top-1/2 transform -translate-y-1/2 w-4 h-4 text-slate-500"
              fill="none"
              stroke="currentColor"
              viewBox="0 0 24 24"
            >
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z" />
            </svg>
            <input
              type="text"
              placeholder="Search logs, devices, users..."
              value={searchQuery}
              onChange={handleSearch}
              className="w-full pl-10 pr-10 py-2 bg-slate-800 border border-slate-700 rounded-lg text-white placeholder-slate-500 focus:outline-none focus:border-red-600 transition-colors"
            />
            {searchQuery && (
              <button
                onClick={handleClearSearch}
                className="absolute right-3 top-1/2 transform -translate-y-1/2 p-1 hover:bg-slate-700 rounded text-slate-400 hover:text-slate-200"
              >
                <svg className="w-4 h-4" fill="currentColor" viewBox="0 0 20 20">
                  <path fillRule="evenodd" d="M4.293 4.293a1 1 0 011.414 0L10 8.586l4.293-4.293a1 1 0 111.414 1.414L11.414 10l4.293 4.293a1 1 0 01-1.414 1.414L10 11.414l-4.293 4.293a1 1 0 01-1.414-1.414L8.586 10 4.293 5.707a1 1 0 010-1.414z" clipRule="evenodd" />
                </svg>
              </button>
            )}
          </div>
        </div>

        {/* Right: Filters + User Menu */}
        <div className="flex items-center gap-2">
          {/* Filter Dropdown */}
          <div className="relative">
            <button
              onClick={() => setShowFilterDropdown(!showFilterDropdown)}
              className="p-2 hover:bg-slate-800 rounded-lg text-slate-300 hover:text-white transition-colors"
              title="Toggle filters"
            >
              <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M3 4a1 1 0 011-1h16a1 1 0 011 1v2.586a1 1 0 01-.293.707l-6.414 6.414a1 1 0 00-.293.707V17l-4 4v-6.586a1 1 0 00-.293-.707L3.293 7.293A1 1 0 013 6.586V4z" />
              </svg>
            </button>

            {/* Filter Dropdown Menu */}
            {showFilterDropdown && (
              <div className="absolute right-0 mt-2 w-56 bg-slate-800 border border-slate-700 rounded-lg shadow-lg p-4 space-y-3">
                {/* Severity Filter */}
                <div>
                  <label className="block text-sm font-medium text-slate-300 mb-2">
                    Severity
                  </label>
                  <div className="space-y-1">
                    {['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((severity) => (
                      <label key={severity} className="flex items-center gap-2 cursor-pointer">
                        <input
                          type="checkbox"
                          defaultChecked={severity === 'CRITICAL' || severity === 'HIGH'}
                          onChange={(e) =>
                            onFilter?.({
                              severity,
                              checked: e.target.checked,
                            })
                          }
                          className="rounded border-slate-600 bg-slate-700 text-red-600 cursor-pointer"
                        />
                        <span className="text-sm text-slate-300">{severity}</span>
                      </label>
                    ))}
                  </div>
                </div>

                {/* Time Range Filter */}
                <div>
                  <label className="block text-sm font-medium text-slate-300 mb-2">
                    Time Range
                  </label>
                  <select className="w-full bg-slate-700 border border-slate-600 rounded px-3 py-2 text-sm text-white">
                    <option>Last 1 hour</option>
                    <option>Last 24 hours</option>
                    <option>Last 7 days</option>
                    <option>Last 30 days</option>
                  </select>
                </div>
              </div>
            )}
          </div>

          {/* Notifications */}
          <button className="p-2 hover:bg-slate-800 rounded-lg text-slate-300 hover:text-white transition-colors relative">
            <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M15 17h5l-1.405-1.405A2.032 2.032 0 0118 14.158V11a6.002 6.002 0 00-4-5.659V5a2 2 0 10-4 0v.341C7.67 6.165 6 8.388 6 11v3.159c0 .538-.214 1.055-.595 1.436L4 17h5m6 0v1a3 3 0 11-6 0v-1m6 0H9" />
            </svg>
            <span className="absolute top-0 right-0 w-2 h-2 bg-red-600 rounded-full"></span>
          </button>

          {/* User Menu */}
          <button className="flex items-center gap-2 p-2 hover:bg-slate-800 rounded-lg transition-colors">
            <div className="w-6 h-6 bg-gradient-to-br from-red-600 to-red-700 rounded-full"></div>
          </button>
        </div>
      </div>
    </header>
  );
};

export default Topbar;
