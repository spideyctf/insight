# InSight Frontend - React + TypeScript Dashboard

Production-level SOC cybersecurity dashboard for the InSight insider threat detection system.

## 🚀 Quick Start

### Prerequisites
- Node.js 16+ and npm/yarn
- Backend API running (`http://localhost:8000`)

### Installation

```bash
# Create React app with TypeScript
npx create-react-app insight-frontend --template typescript
cd insight-frontend

# Install dependencies
npm install axios react-router-dom recharts
npm install -D tailwindcss postcss autoprefixer
npx tailwindcss init -p

# Copy the frontend files from this directory to src/
```

### Tailwind Setup

Update `tailwind.config.js`:
```javascript
module.exports = {
  content: ['./src/**/*.{js,jsx,ts,tsx}'],
  theme: {
    extend: {
      colors: {
        slate: {
          950: '#030712',
        },
      },
    },
  },
  plugins: [],
};
```

Update `src/index.css`:
```css
@tailwind base;
@tailwind components;
@tailwind utilities;

* {
  @apply scroll-smooth;
}
```

### Environment Variables

Create `.env`:
```env
REACT_APP_API_URL=http://localhost:8000
REACT_APP_ENVIRONMENT=development
```

### Run Development Server

```bash
npm start
```

Visit `http://localhost:3000` → Navigate to `/logs`

---

## 📁 Project Structure

```
src/
├── components/
│   ├── Sidebar.tsx              # Navigation sidebar
│   ├── Topbar.tsx               # Top navigation + search
│   ├── LogsTable.tsx            # Main logs table (pagination, filters)
│   ├── Layout.tsx               # Layout wrapper
│   └── index.ts                 # Export all
├── pages/
│   ├── LogsPage.tsx             # Logs table page
│   ├── DashboardPage.tsx        # (TODO) Stats & charts
│   ├── AlertsPage.tsx           # (TODO) High risk alerts
│   └── DevicesPage.tsx          # (TODO) Connected devices
├── api/
│   └── client.ts                # Axios API client
├── hooks/
│   ├── useLogsQuery.ts          # Fetch logs with filters
│   └── useAlerts.ts             # (TODO) Fetch alerts
├── types/
│   └── index.ts                 # TypeScript types
├── styles/
│   └── globals.css              # Global styles
├── App.tsx                      # Main routing
└── index.tsx                    # Entry point
```

---

## 🎨 Components

### LogsTable
**Most important component** - handles:
- Pagination (50 logs/page)
- Real-time filtering by severity
- Sorting by timestamp/severity
- Expandable log details modal
- Color-coded risk levels

**Usage:**
```typescript
<LogsTable
  logs={logs}
  isLoading={isLoading}
  total={totalLogs}
  currentPage={currentPage}
  pageSize={50}
  onPageChange={handlePageChange}
  onFiltersChange={handleFiltersChange}
/>
```

### Layout
Wraps all pages with:
- Sidebar navigation
- Top search bar
- Header with alert badge

**Usage:**
```typescript
<Layout alertCount={5}>
  <YourContent />
</Layout>
```

### Sidebar
Navigation with:
- 5 main sections (Dashboard, Logs, Alerts, Devices, Settings)
- Badge for alert count
- Collapsible design
- SOC-style dark theme (slate-900)

### Topbar
Features:
- Search across logs/devices/users
- Dynamic filter dropdown
- Notification bell
- User menu placeholder

---

## 🔌 API Integration

### Client Setup

The `api/client.ts` file provides a complete API client:

```typescript
import { api } from './api/client';

// Get logs with pagination + filters
const response = await api.getLogs({
  limit: 50,
  offset: 0,
  severity: ['CRITICAL', 'HIGH'],
  device_id: 'kaliVM',
  search: 'login',
});

// Get devices
const devices = await api.getDevices();

// Get summary stats
const summary = await api.getLogsSummary();

// Get alerts
const alerts = await api.getAlerts();

// Score a user
const risk = await api.scoreUser(userActivityData);
```

### Endpoints Used

| Method | Endpoint | Purpose |
|--------|----------|---------|
| GET | `/api/logs` | Query logs (with filters, pagination) |
| GET | `/api/logs/devices` | List connected devices |
| GET | `/api/logs/summary` | Log statistics |
| POST | `/score` | Calculate risk score |
| GET | `/users/high-risk` | Get high-risk users |
| GET | `/health` | API health check |

### Configuration

API URL is set via environment variable `REACT_APP_API_URL`.

For remote API access, update `.env`:
```env
REACT_APP_API_URL=http://192.168.29.60:8000
```

---

## 🎯 Features Implemented

✅ **Logs Page**
- Efficiently renders 1000+ logs without lag
- Pagination (50 per page)
- Real-time filtering by severity
- Search across logs
- Sortable columns (timestamp, severity)
- Expandable details modal
- Color-coded risk levels
- Export log button (placeholder)

✅ **Layout Components**
- Dark SOC theme (slate/red)
- Responsive sidebar (collapsible)
- Search bar with clear button
- Filter dropdown
- Navigation with badges
- Consistent spacing & typography

✅ **API Integration**
- Axios client with timeout
- Error handling
- Environment-based URL configuration
- Response typing

---

## 📊 Performance Optimizations

1. **Pagination** - Only 50 logs per page (not all at once)
2. **Memoization** - `useMemo` for sorted logs
3. **Lazy Sort** - Sort happens on demand, not on render
4. **Modal Portals** - Details modal doesn't affect table
5. **Conditional Rendering** - Hide filter dropdown when not needed

---

## 🎨 Dark Theme Colors

```
Primary BG:     #030712 (slate-950)
Secondary BG:   #0f172a (slate-900)
Tertiary BG:    #1e293b (slate-800)
Tertiary BG:    #334155 (slate-700)

Text Primary:   #ffffff (white)
Text Secondary: #cbd5e1 (slate-300)
Text Tertiary:  #94a3b8 (slate-400)

Accent Red:     #dc2626 (red-600)
Alert Red:      #7f1d1d (red-900)

Status Green:   #16a34a (green-600)
Status Yellow:  #ca8a04 (yellow-600)
Status Orange:  #ea580c (orange-600)
```

---

## 🚀 Next Steps (Not Yet Built)

1. **Dashboard Page** - Stats cards + Risk charts
   - Total logs card
   - Alert count card
   - Chart.js or Recharts for:
     - Risk distribution (pie chart)
     - Activity timeline (line chart)
     - Top risk users (bar chart)

2. **Alerts Page** - Dedicated alerts list
   - Filter HIGH & CRITICAL only
   - Show affected user/device
   - Show explanations
   - Quick action buttons

3. **Devices Page** - Connected devices list
   - Table of all devices
   - Last update time
   - OS type
   - Log count
   - Status indicator

4. **Enhanced Features**
   - Real-time WebSocket updates
   - Export to CSV
   - Date range picker
   - Advanced search syntax
   - User profile modal
   - Risk score details

---

## 📝 Setup Checklist

- [ ] Create React app with TypeScript
- [ ] Install dependencies (axios, react-router-dom, tailwindcss)
- [ ] Configure Tailwind
- [ ] Copy frontend files to src/
- [ ] Create .env with API URL
- [ ] Run `npm start`
- [ ] Verify logs page loads
- [ ] Test pagination & filters
- [ ] Test search functionality
- [ ] Verify API calls in Network tab
- [ ] Deploy to production (Vercel, Netlify, etc.)

---

## 🔧 Development

### Style Guide

- Use TypeScript for type safety
- Functional components + hooks
- Tailwind classes for styling
- Re-usable components over one-off solutions
- Prop drilling for simple state, Context/Redux for complex

### Component Naming
- Page components end in `Page` (e.g., `LogsPage`)
- Layout components end in `Layout` (e.g., `SidebarLayout`)
- Hook functions start with `use` (e.g., `useLogsQuery`)

### API Calls
- Centralize in `api/client.ts`
- Use hooks like `useLogsQuery` for page state
- Handle loading/error states consistently

---

## 📚 Resources

- [React Docs](https://react.dev)
- [TypeScript Handbook](https://www.typescriptlang.org/docs/)
- [Tailwind CSS](https://tailwindcss.com/docs)
- [React Router](https://reactrouter.com/docs)
- [Axios](https://axios-http.com/docs/intro)

---

## 📄 License

MIT - Part of InSight project
