import React, { useState, useEffect } from 'react';
import axios from 'axios';
import { ShieldAlert, Activity, CheckCircle, Shield } from 'lucide-react';
import { PieChart, Pie, Cell, ResponsiveContainer, Tooltip, Legend } from 'recharts';

const StatCard = ({ title, value, icon: Icon, colorClass }) => (
  <div className="bg-slate-800 border border-slate-700 rounded-xl p-6 flex items-center space-x-5 shadow-lg transition-transform hover:-translate-y-1 duration-300">
    <div className={`p-4 rounded-xl ${colorClass.bg}`}>
      <Icon className={`w-8 h-8 ${colorClass.text}`} />
    </div>
    <div>
      <p className="text-slate-400 text-sm font-medium uppercase tracking-wider mb-1">{title}</p>
      <h3 className="text-3xl font-bold text-white tracking-tight">{value}</h3>
    </div>
  </div>
);

const DashboardOverview = () => {
  const [stats, setStats] = useState({ totalRequests: 0, blockedThreats: 0, systemStatus: 'Loading...' });
  const [threatData, setThreatData] = useState([]);

  useEffect(() => {
    const fetchData = async () => {
      try {
        const API_BASE_URL = import.meta.env.VITE_API_URL || 'http://localhost:5000';
        
        const statsRes = await axios.get(`${API_BASE_URL}/api/stats`);
        setStats(statsRes.data);

        const distRes = await axios.get(`${API_BASE_URL}/api/threat-distribution`);
        setThreatData(distRes.data.length > 0 ? distRes.data : [{ name: 'Safe (No Threats)', value: 1, color: '#10b981' }]);
      } catch (error) {
        console.error('Error fetching data:', error);
        setStats(prev => ({ ...prev, systemStatus: 'Connection Error' }));
      }
    };

    fetchData();
    const interval = setInterval(fetchData, 3000); // อัปเดตทุก 3 วินาที
    return () => clearInterval(interval);
  }, []);

  return (
    <div className="min-h-screen bg-slate-900 p-8 text-slate-100 font-sans">
      <div className="max-w-6xl mx-auto">
        
        <div className="flex items-center space-x-3 mb-8">
          <div className="bg-indigo-500 bg-opacity-20 p-2 rounded-lg">
            <Shield className="w-8 h-8 text-indigo-400" />
          </div>
          <div>
            <h1 className="text-2xl font-bold tracking-wide">WAF Security Overview</h1>
            <p className="text-slate-400 text-sm">Real-time threat monitoring and analytics</p>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-6 mb-8">
          <StatCard 
            title="Total Requests" 
            value={stats.totalRequests.toLocaleString()} 
            icon={Activity} 
            colorClass={{ bg: 'bg-blue-500/15', text: 'text-blue-500' }} 
          />
          <StatCard 
            title="Blocked Threats" 
            value={stats.blockedThreats.toLocaleString()} 
            icon={ShieldAlert} 
            colorClass={{ bg: 'bg-red-500/15', text: 'text-red-500' }} 
          />
          <StatCard 
            title="System Status" 
            value={stats.systemStatus} 
            icon={stats.systemStatus.includes('Error') ? ShieldAlert : CheckCircle} 
            colorClass={stats.systemStatus.includes('Error') ? { bg: 'bg-red-500/15', text: 'text-red-500' } : { bg: 'bg-emerald-500/15', text: 'text-emerald-500' }} 
          />
        </div>

        <div className="bg-slate-800 border border-slate-700 rounded-xl p-6 shadow-lg flex flex-col md:flex-row gap-8">
          
          <div className="flex-1">
            <h2 className="text-lg font-semibold mb-6 text-slate-200">Threat Distribution (Last 24h)</h2>
            <div className="h-[300px] w-full">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={threatData}
                    cx="50%"
                    cy="50%"
                    innerRadius={80}
                    outerRadius={110}
                    paddingAngle={5}
                    dataKey="value"
                    stroke="none"
                  >
                    {threatData.map((entry, index) => (
                      <Cell key={`cell-${index}`} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip 
                    contentStyle={{ backgroundColor: '#1e293b', borderColor: '#334155', borderRadius: '8px', color: '#f8fafc' }}
                    itemStyle={{ color: '#fff' }}
                    formatter={(value) => [`${value}%`, 'Proportion']}
                  />
                  <Legend verticalAlign="bottom" height={36} iconType="circle" />
                </PieChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="md:w-1/3 flex flex-col justify-center border-t md:border-t-0 md:border-l border-slate-700 pt-6 md:pt-0 md:pl-8">
            <h3 className="text-slate-300 font-medium mb-4">Quick Insights</h3>
            <ul className="space-y-4">
              <li className="flex items-start space-x-3">
                <span className="w-2 h-2 mt-2 rounded-full bg-red-500"></span>
                <p className="text-sm text-slate-400"><strong className="text-slate-200">SQL Injection</strong> ยังคงเป็นรูปแบบการโจมตีที่พบมากที่สุดในสัปดาห์นี้</p>
              </li>
              <li className="flex items-start space-x-3">
                <span className="w-2 h-2 mt-2 rounded-full bg-emerald-500"></span>
                <p className="text-sm text-slate-400">ระบบบล็อกการโจมตีทั้งหมดได้สำเร็จ อัตราการป้องกันอยู่ที่ <strong className="text-slate-200">100%</strong></p>
              </li>
            </ul>
          </div>
          
        </div>

      </div>
    </div>
  );
};

export default DashboardOverview;
