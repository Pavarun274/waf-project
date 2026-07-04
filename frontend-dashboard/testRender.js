import React from 'react';
import { renderToString } from 'react-dom/server';
import DashboardOverview from './src/components/DashboardOverview.jsx';

try {
  console.log(renderToString(<DashboardOverview />));
} catch(e) {
  console.error("ERROR:", e);
}
