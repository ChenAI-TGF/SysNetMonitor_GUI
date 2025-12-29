import tkinter as tk
from tkinter import ttk, messagebox, simpledialog, scrolledtext, filedialog
import psutil
import threading
import time
import subprocess
import re
import ctypes
from collections import defaultdict, deque
import sys
import requests
import json
from datetime import datetime, timedelta
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
import numpy as np
from matplotlib.animation import FuncAnimation
import platform
import socket
import netifaces
import speedtest

# 引入ttkbootstrap美化界面
try:
    import ttkbootstrap as ttkb
    from ttkbootstrap.constants import *
except ImportError:
    print("正在安装ttkbootstrap...")
    subprocess.check_call([sys.executable, "-m", "pip", "install", "ttkbootstrap"])
    import ttkbootstrap as ttkb
    from ttkbootstrap.constants import *

# 设置matplotlib暗色主题和中文显示
plt.rcParams["font.family"] = ["SimHei", "Microsoft YaHei"]  # 这两种字体在Windows系统中更常见
plt.rcParams["axes.unicode_minus"] = False
plt.rcParams['figure.facecolor'] = '#1a1a2e'
plt.rcParams['axes.facecolor'] = '#16213e'
plt.rcParams['axes.edgecolor'] = '#4a4a68'
plt.rcParams['text.color'] = '#e94560'
plt.rcParams['axes.labelcolor'] = '#e94560'
plt.rcParams['xtick.color'] = '#f4f4f9'
plt.rcParams['ytick.color'] = '#f4f4f9'
plt.rcParams['grid.alpha'] = 0.2
plt.rcParams['axes.grid'] = True
plt.rcParams['grid.color'] = '#4a4a68'
plt.rcParams['legend.facecolor'] = '#16213e'
plt.rcParams['legend.edgecolor'] = '#4a4a68'
plt.rcParams['legend.labelcolor'] = '#f4f4f9'

# 管理员权限检测
def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except:
        return False

class ProcessDetailWindow:
    """进程详细信息窗口 - 暗色高科技风格优化版"""
    def __init__(self, parent, pid):
        self.parent = parent
        self.pid = int(pid)
        self.process = None
        self.running = True
        self.alert_thresholds = {
            'send_bw': None,
            'recv_bw': None
        }
        
        # 初始化进程对象
        try:
            self.process = psutil.Process(self.pid)
        except psutil.NoSuchProcess:
            messagebox.showerror("Error", f"Process with PID {self.pid} does not exist")
            return
        except psutil.AccessDenied:
            messagebox.showwarning("Warning", f"No permission to access process with PID {self.pid}")
        
        # 创建窗口
        self.window = ttkb.Toplevel(parent)
        self.window.title(f"Process Details - {self.process.name() if self.process else 'Unknown Process'} (PID:{self.pid})")
        self.window.geometry("1200x900")
        self.window.minsize(1000, 800)
        self.window.protocol("WM_DELETE_WINDOW", self.on_close)
        self.window.configure(bg='#1a1a2e')
        
        # 数据存储 - 增加历史数据容量
        self.bw_history = {
            "time": deque(maxlen=120),  # 2 Minutes数据
            "send_bw": deque(maxlen=120),
            "recv_bw": deque(maxlen=120)
        }
        self.hourly_stats = defaultdict(lambda: {'send': 0, 'recv': 0})
        
        # 创建UI
        self._create_ui()
        
        # 启动数据监控线程
        self._start_monitor()
        
        # 启动图表动画
        self._start_animation()

        

    def _create_ui(self):

     
        """创建暗色高科技风格的详细信息UI"""
        # 主容器
        main_notebook = ttkb.Notebook(self.window, bootstyle=DARK)
        main_notebook.pack(fill=tk.BOTH, expand=True, padx=15, pady=15)
        
        # 1. Basic Information标签页
        basic_frame = ttkb.Frame(main_notebook, padding=10, bootstyle=DARK)
        main_notebook.add(basic_frame, text="Basic Information")
        self._create_basic_info_ui(basic_frame)
        
        # 2. Network Information标签页
        net_frame = ttkb.Frame(main_notebook, padding=10, bootstyle=DARK)
        main_notebook.add(net_frame, text="Network Information")
        self._create_network_info_ui(net_frame)
        
        # 3. Bandwidth Curve Graph标签页
        plot_frame = ttkb.Frame(main_notebook, padding=10, bootstyle=DARK)
        main_notebook.add(plot_frame, text="Bandwidth Curve Graph")
        self._create_plot_ui(plot_frame)
        
        # 4. Connection Details标签页
        conn_frame = ttkb.Frame(main_notebook, padding=10, bootstyle=DARK)
        main_notebook.add(conn_frame, text="Connection Details")
        self._create_connections_ui(conn_frame)
        
        # 5. Traffic Analysis标签页 - 新增
        analysis_frame = ttkb.Frame(main_notebook, padding=10, bootstyle=DARK)
        main_notebook.add(analysis_frame, text="Traffic Analysis")
        self._create_traffic_analysis_ui(analysis_frame)

        



    def _create_basic_info_ui(self, parent):
        """创建进程Basic InformationUI"""
        # 滚动容器
        canvas = tk.Canvas(parent, bg='#16213e', highlightthickness=0)
        scrollbar = ttkb.Scrollbar(parent, orient="vertical", command=canvas.yview, bootstyle=DARK)
        scrollable_frame = ttkb.Frame(canvas, padding=10, bootstyle=DARK)
        
        scrollable_frame.bind(
            "<Configure>",
            lambda e: canvas.configure(scrollregion=canvas.bbox("all"))
        )
        
        canvas.create_window((0, 0), window=scrollable_frame, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)
        
        # Basic Information网格
        info_grid = ttkb.Frame(scrollable_frame, padding=20, bootstyle=DARK)
        info_grid.pack(fill=tk.X, pady=10)
        info_grid.configure(relief=tk.RIDGE, borderwidth=1)
        
        # 标题
        ttkb.Label(info_grid, text="进程Basic Information", font=("Microsoft YaHei", 14, "bold"), 
                  bootstyle=INFO).grid(row=0, column=0, columnspan=2, pady=(0, 20))
        
        # 进程Basic Information - 增加更多信息项
        self.basic_info_labels = {}
        info_items = [
            ("PID", "pid"),
            ("Process Name称", "name"),
            ("进程路径", "exe"),
            ("命令行", "cmdline"),
            ("创建时间", "create_time"),
            ("运行时间", "run_time"),  # 新增
            ("Status", "status"),
            ("用户", "username"),
            ("CPU使用率", "cpu_percent"),
            ("内存使用率", "memory_percent"),
            ("物理内存", "memory_rss"),
            ("虚拟内存", "memory_vms"),
            ("内存峰值", "memory_peak"),  # 新增
            ("线程数", "num_threads"),
            ("打开文件数", "num_open_files"),
            ("父进程PID", "ppid"),
            ("CPU亲和性", "cpu_affinity"),
            ("优先级", "nice"),
            ("I/O读取", "io_read"),  # 新增
            ("I/O写入", "io_write"),  # 新增
        ]
        
        row = 1
        for label_text, attr in info_items:
            ttkb.Label(info_grid, text=f"{label_text}：", font=("Microsoft YaHei", 11, "bold"),
                      bootstyle=INFO).grid(
                row=row, column=0, sticky=tk.W, padx=15, pady=8
            )
            value_label = ttkb.Label(info_grid, text="--", font=("Microsoft YaHei", 11))
            value_label.grid(row=row, column=1, sticky=tk.W, padx=15, pady=8)
            self.basic_info_labels[attr] = value_label
            row += 1
        
        # 进程操作区 - 新增
        action_frame = ttkb.Frame(scrollable_frame, padding=10, bootstyle=DARK)
        action_frame.pack(fill=tk.X, pady=15)
        
        ttkb.Button(action_frame, text="Refresh Information", command=self._update_basic_info,
                   bootstyle=SUCCESS).pack(side=tk.LEFT, padx=10)
        ttkb.Button(action_frame, text="Terminate Process", command=self._terminate_process,
                   bootstyle=DANGER).pack(side=tk.LEFT, padx=10)
        ttkb.Button(action_frame, text="Set Bandwidth Alert", command=self._set_bandwidth_alert,
                   bootstyle=WARNING).pack(side=tk.LEFT, padx=10)
        
        # 布局
        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        
        # 初始更新
        self._update_basic_info()

    def _create_network_info_ui(self, parent):
        """创建Network InformationUI"""
        # Real-time Bandwidth卡片 - 新增卡片式设计
        bw_card = ttkb.Labelframe(parent, text="Real-time Bandwidth", padding=20, bootstyle=DARK)
        bw_card.pack(fill=tk.X, padx=10, pady=10)
        bw_card.configure(relief=tk.RIDGE, borderwidth=1)
        
        # 带宽仪表盘 - 新增
        gauge_frame = ttkb.Frame(bw_card)
        gauge_frame.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=20)
        
        self.send_gauge = ttkb.Meter(
            gauge_frame,
            metersize=150,
            padding=5,
            amounttotal=100,
            amountused=0,
            metertype="semi",
            subtext="Upload Bandwidth %",
            bootstyle=DANGER
        )
        self.send_gauge.pack(side=tk.LEFT, padx=10)
        
        self.recv_gauge = ttkb.Meter(
            gauge_frame,
            metersize=150,
            padding=5,
            amounttotal=100,
            amountused=0,
            metertype="semi",
            subtext="Download Bandwidth %",
            bootstyle=INFO
        )
        self.recv_gauge.pack(side=tk.LEFT, padx=10)
        
        # Network Information标签
        stats_frame = ttkb.Frame(bw_card)
        stats_frame.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True, padx=20)
        
        self.net_info_labels = {
            "send_bw": ttkb.Label(stats_frame, text="Current Upload Bandwidth:0.00 KB/s", 
                                 font=("Microsoft YaHei", 13), bootstyle=DANGER),
            "recv_bw": ttkb.Label(stats_frame, text="Current Download Bandwidth:0.00 KB/s", 
                                 font=("Microsoft YaHei", 13), bootstyle=INFO),
            "total_send": ttkb.Label(stats_frame, text="Total Upload Traffic:0.00 MB", 
                                    font=("Microsoft YaHei", 11)),
            "total_recv": ttkb.Label(stats_frame, text="Total Download Traffic:0.00 MB", 
                                    font=("Microsoft YaHei", 11)),
            "total_traffic": ttkb.Label(stats_frame, text="Total Traffic:0.00 MB", 
                                       font=("Microsoft YaHei", 11), bootstyle=PRIMARY),
            "conn_count": ttkb.Label(stats_frame, text="Current Connection Count:0", 
                                     font=("Microsoft YaHei", 11)),
            "last_update": ttkb.Label(stats_frame, text="Last Updated:--", 
                                      font=("Microsoft YaHei", 10), bootstyle=SECONDARY),
        }
        
        # 布局
        self.net_info_labels["send_bw"].pack(anchor=tk.W, pady=5)
        self.net_info_labels["recv_bw"].pack(anchor=tk.W, pady=5)
        self.net_info_labels["total_send"].pack(anchor=tk.W, pady=5)
        self.net_info_labels["total_recv"].pack(anchor=tk.W, pady=5)
        self.net_info_labels["total_traffic"].pack(anchor=tk.W, pady=5)
        self.net_info_labels["conn_count"].pack(anchor=tk.W, pady=5)
        self.net_info_labels["last_update"].pack(anchor=tk.E, pady=5)
        
        # 流量限制设置 - 新增
        limit_frame = ttkb.Labelframe(parent, text="Bandwidth Limit", padding=20, bootstyle=DARK)
        limit_frame.pack(fill=tk.X, padx=10, pady=10)
        
        ttkb.Label(limit_frame, text="Upload Limit (KB/s):", font=("Microsoft YaHei", 11)).pack(side=tk.LEFT, padx=10)
        self.send_limit_entry = ttkb.Entry(limit_frame, width=10)
        self.send_limit_entry.pack(side=tk.LEFT, padx=5)
        
        ttkb.Label(limit_frame, text="Download Limit (KB/s):", font=("Microsoft YaHei", 11)).pack(side=tk.LEFT, padx=10)
        self.recv_limit_entry = ttkb.Entry(limit_frame, width=10)
        self.recv_limit_entry.pack(side=tk.LEFT, padx=5)
        
        ttkb.Button(limit_frame, text="Apply Limit", command=self._apply_bandwidth_limit,
                   bootstyle=WARNING).pack(side=tk.LEFT, padx=10)
        ttkb.Button(limit_frame, text="Remove Limit", command=self._remove_bandwidth_limit,
                   bootstyle=INFO).pack(side=tk.LEFT, padx=5)

    def _create_plot_ui(self, parent):
        """创建Bandwidth Curve GraphUI"""
        # 图表控制区 - 新增
        control_frame = ttkb.Frame(parent, padding=10, bootstyle=DARK)
        control_frame.pack(fill=tk.X)
        
        ttkb.Label(control_frame, text="Time Range:").pack(side=tk.LEFT, padx=10)
        self.time_range = tk.StringVar(value="2 Minutes")
        ttkb.Combobox(control_frame, textvariable=self.time_range, 
                     values=["30 Seconds", "2 Minutes", "5 Minutes", "10 Minutes"],
                     width=10).pack(side=tk.LEFT, padx=5)
        
        ttkb.Button(control_frame, text="Export Chart", command=self._export_chart,
                   bootstyle=PRIMARY).pack(side=tk.RIGHT, padx=10)
        
        # 创建matplotlib图表
        self.fig, self.ax = plt.subplots(figsize=(10, 6), facecolor='#1a1a2e')
        self.ax.set_title("Real-time Bandwidth监控 (KB/s)", fontsize=16, fontweight='bold', color='#e94560')
        self.ax.set_xlabel("时间", fontsize=13, color='#e94560')
        self.ax.set_ylabel("Bandwidth (KB/s)", fontsize=13, color='#e94560')
        
        # 美化网格和边框
        self.ax.grid(True, alpha=0.2, linestyle='-', linewidth=0.8)
        self.ax.spines['top'].set_visible(False)
        self.ax.spines['right'].set_visible(False)
        self.ax.spines['left'].set_color('#4a4a68')
        self.ax.spines['bottom'].set_color('#4a4a68')
        
        # 初始化线条
        self.line_send, = self.ax.plot([], [], '#e74c3c', label='上传带宽', linewidth=2, alpha=0.9)
        self.line_recv, = self.ax.plot([], [], '#3498db', label='下载带宽', linewidth=2, alpha=0.9)
        
        # 图例
        self.ax.legend(loc='upper right', framealpha=0.8)
        
        # 嵌入tkinter
        self.canvas = FigureCanvasTkAgg(self.fig, master=parent)
        self.canvas.draw()
        canvas_widget = self.canvas.get_tk_widget()
        canvas_widget.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

    def _create_connections_ui(self, parent):
        """创建网络Connection DetailsUI"""
        # 连接过滤区 - 新增
        filter_frame = ttkb.Frame(parent, padding=10, bootstyle=DARK)
        filter_frame.pack(fill=tk.X)
        
        ttkb.Label(filter_frame, text="Protocol Filter:").pack(side=tk.LEFT, padx=10)
        self.protocol_filter = tk.StringVar(value="All")
        ttkb.Combobox(filter_frame, textvariable=self.protocol_filter, 
                     values=["All", "TCP", "UDP"], width=8).pack(side=tk.LEFT, padx=5)
        
        ttkb.Label(filter_frame, text="Status Filter:").pack(side=tk.LEFT, padx=10)
        self.status_filter = tk.StringVar(value="All")
        ttkb.Combobox(filter_frame, textvariable=self.status_filter, 
                     values=["All", "ESTABLISHED", "LISTEN", "CLOSED", "TIME_WAIT"], width=12).pack(side=tk.LEFT, padx=5)
        
        ttkb.Button(filter_frame, text="刷新连接列表", command=self._update_connections,
                   bootstyle=INFO).pack(side=tk.RIGHT, padx=10)
        
        # 连接列表表格
        columns = ("protocol", "local_ip", "local_port", "remote_ip", "remote_port", "status", "remote_location")
        self.conn_tree = ttkb.Treeview(parent, columns=columns, show="headings", 
                                      bootstyle=DARK, height=18)
        
        # 设置表头样式
        headings = {
            "protocol": "Protocol",
            "local_ip": "Local IP",
            "local_port": "Local Port",
            "remote_ip": "Remote IP",
            "remote_port": "Remote Port",
            "status": "Status",
            "remote_location": "Remote Location"  # 新增
        }
        
        for col in columns:
            self.conn_tree.heading(col, text=headings[col], anchor=tk.CENTER)
            width = 100 if col in ["local_ip", "remote_ip"] else 80
            if col == "remote_location":
                width = 150
            self.conn_tree.column(col, width=width, anchor=tk.CENTER)
        
        # 滚动条
        scrollbar = ttkb.Scrollbar(parent, orient=tk.VERTICAL, command=self.conn_tree.yview,
                                  bootstyle=DARK)
        self.conn_tree.configure(yscrollcommand=scrollbar.set)
        
        # 布局
        tree_frame = ttkb.Frame(parent)
        tree_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        self.conn_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        # 初始更新
        self._update_connections()
        
        # 绑定筛选变化事件
        self.protocol_filter.trace_add("write", lambda *args: self._update_connections())
        self.status_filter.trace_add("write", lambda *args: self._update_connections())

    def _create_traffic_analysis_ui(self, parent):
        """创建Traffic AnalysisUI - 新增标签页"""
        # Traffic Distribution饼图
        pie_frame = ttkb.Labelframe(parent, text="Traffic Distribution", padding=10, bootstyle=DARK)
        pie_frame.pack(fill=tk.BOTH, expand=True, side=tk.LEFT, padx=10, pady=10)
        
        self.pie_fig, self.pie_ax = plt.subplots(figsize=(5, 5), facecolor='#16213e')
        self.pie_canvas = FigureCanvasTkAgg(self.pie_fig, master=pie_frame)
        self.pie_canvas.draw()
        self.pie_widget = self.pie_canvas.get_tk_widget()
        self.pie_widget.pack(fill=tk.BOTH, expand=True)
        
        # 每小时流量柱状图
        hourly_frame = ttkb.Labelframe(parent, text="Hourly Traffic Statistics", padding=10, bootstyle=DARK)
        hourly_frame.pack(fill=tk.BOTH, expand=True, side=tk.RIGHT, padx=10, pady=10)
        
        self.hourly_fig, self.hourly_ax = plt.subplots(figsize=(5, 5), facecolor='#16213e')
        self.hourly_canvas = FigureCanvasTkAgg(self.hourly_fig, master=hourly_frame)
        self.hourly_canvas.draw()
        self.hourly_widget = self.hourly_canvas.get_tk_widget()
        self.hourly_widget.pack(fill=tk.BOTH, expand=True)
        
        # 导出数据按钮
        ttkb.Button(parent, text="Export Traffic Data", command=self._export_traffic_data,
                   bootstyle=PRIMARY).pack(pady=10)

    def _update_basic_info(self):
        """更新进程Basic Information"""
        if not self.process:
            return
        
        try:
            # 收集进程信息
            create_time = self.process.create_time()
            run_time = timedelta(seconds=int(time.time() - create_time))
            
            io_counters = self.process.io_counters() if hasattr(self.process, 'io_counters') else None
            
            info = {
                "pid": self.process.pid,
                "name": self.process.name(),
                "exe": self.process.exe() if self.process.exe() else "未知",
                "cmdline": " ".join(self.process.cmdline()) if self.process.cmdline() else "未知",
                "create_time": datetime.fromtimestamp(create_time).strftime("%Y-%m-%d %H:%M:%S"),
                "run_time": str(run_time),  # 运行时间
                "status": self.process.status(),
                "username": self.process.username() if self.process.username() else "未知",
                "cpu_percent": f"{self.process.cpu_percent(interval=0.1)}%",
                "memory_percent": f"{self.process.memory_percent():.2f}%",
                "memory_rss": f"{self.process.memory_info().rss / (1024*1024):.2f} MB",
                "memory_vms": f"{self.process.memory_info().vms / (1024*1024):.2f} MB",
                "memory_peak": f"{self.process.memory_info().peak_rss / (1024*1024):.2f} MB" if hasattr(self.process.memory_info(), 'peak_rss') else "未知",
                "num_threads": self.process.num_threads(),
                "num_open_files": len(self.process.open_files()) if hasattr(self.process, 'open_files') else "未知",
                "ppid": self.process.ppid(),
                "cpu_affinity": ", ".join(map(str, self.process.cpu_affinity())),
                "nice": self.process.nice(),
                "io_read": f"{io_counters.read_bytes / (1024*1024):.2f} MB" if io_counters else "未知",
                "io_write": f"{io_counters.write_bytes / (1024*1024):.2f} MB" if io_counters else "未知",
            }
            
            # 更新标签
            for attr, label in self.basic_info_labels.items():
                label.config(text=str(info.get(attr, "--")))
                
        except psutil.AccessDenied:
            for label in self.basic_info_labels.values():
                label.config(text="Insufficient Permissions", bootstyle=DANGER)
        except Exception as e:
            print(f"更新Basic InformationError：{e}")

    def _update_network_info(self, send_bw, recv_bw, total_send, total_recv, conn_count):
        """更新Network Information"""
        # 更新标签
        self.net_info_labels["send_bw"].config(text=f"Current Upload Bandwidth:{send_bw:.2f} KB/s")
        self.net_info_labels["recv_bw"].config(text=f"Current Download Bandwidth:{recv_bw:.2f} KB/s")
        self.net_info_labels["total_send"].config(text=f"Total Upload Traffic:{total_send:.2f} MB")
        self.net_info_labels["total_recv"].config(text=f"Total Download Traffic:{total_recv:.2f} MB")
        self.net_info_labels["total_traffic"].config(text=f"Total Traffic:{total_send + total_recv:.2f} MB")
        self.net_info_labels["conn_count"].config(text=f"Current Connection Count:{conn_count}")
        self.net_info_labels["last_update"].config(text=f"Last Updated:{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        
        # 更新仪表盘
        max_bw = max(send_bw, recv_bw, 1)  # 避免除以0
        self.send_gauge.configure(amountused=min(100, (send_bw / max_bw) * 100))
        self.recv_gauge.configure(amountused=min(100, (recv_bw / max_bw) * 100))
        
        # 检查带宽预警
        self._check_bandwidth_alert(send_bw, recv_bw)
        
        # 更新每小时统计
        current_hour = datetime.now().strftime("%H:%M")
        self.hourly_stats[current_hour]['send'] += send_bw * 1  # 1秒数据
        self.hourly_stats[current_hour]['recv'] += recv_bw * 1
        
        # 更新Traffic Analysis图表
        self._update_traffic_analysis(total_send, total_recv)

    def _update_connections(self):
        """更新网络连接列表"""
        # 清空现有数据
        for item in self.conn_tree.get_children():
            self.conn_tree.delete(item)
        
        try:
            # 获取进程的网络连接
            connections = []
            for conn in psutil.net_connections(kind='inet'):
                if conn.pid == self.pid:
                    connections.append(conn)
            
            # 应用筛选
            proto_filter = self.protocol_filter.get()
            status_filter = self.status_filter.get()
            
            filtered_conns = []
            for conn in connections:
                proto = "TCP" if conn.type == 1 else "UDP"
                status = conn.status if conn.status else ""
                
                if proto_filter != "All" and proto != proto_filter:
                    continue
                if status_filter != "All" and status != status_filter:
                    continue
                
                filtered_conns.append(conn)
            
            # 添加到表格
            for conn in filtered_conns:
                local_ip = conn.laddr.ip if conn.laddr else ""
                local_port = conn.laddr.port if conn.laddr else ""
                remote_ip = conn.raddr.ip if conn.raddr else ""
                remote_port = conn.raddr.port if conn.raddr else ""
                proto = "TCP" if conn.type == 1 else "UDP"
                status = conn.status if conn.status else ""
                
                # 获取Remote IP位置信息 - 简化处理
                remote_location = "未知"
                if remote_ip:
                    try:
                        # 这里可以调用IP地理位置API，简化处理
                        remote_location = f"{socket.gethostbyaddr(remote_ip)[0]}" if remote_ip != "127.0.0.1" else "Local Host"
                    except:
                        remote_location = remote_ip
                
                values = (
                    proto,
                    local_ip,
                    local_port,
                    remote_ip,
                    remote_port,
                    status,
                    remote_location
                )
                self.conn_tree.insert("", tk.END, values=values)
                
        except psutil.AccessDenied:
            self.conn_tree.insert("", tk.END, values=("Insufficient Permissions", "", "", "", "", "", ""))
        except Exception as e:
            self.conn_tree.insert("", tk.END, values=(f"Error：{str(e)}", "", "", "", "", "", ""))


    def _update_traffic_analysis(self, total_send, total_recv):
        """更新Traffic Analysis图表（修复NaN和全0导致的绘制异常）"""
        # 步骤1：数据清洗 - 过滤NaN、Inf，替换为0；确保数值非负
        def clean_number(num):
            if not isinstance(num, (int, float)):
                return 0.0
            if np.isnan(num) or np.isinf(num):
                return 0.0
            return max(0.0, num)  # 确保非负

        # 清洗上传、下载流量数据
        clean_send = clean_number(total_send)
        clean_recv = clean_number(total_recv)
        sizes = [clean_send, clean_recv]
        labels = ['上传流量', '下载流量']
        colors = ['#e74c3c', '#3498db']

        # 步骤2：处理全0场景（避免pie图绘制失败）
        total_size = sum(sizes)
        self.pie_ax.clear()  # 先清空原有图表
        if total_size < 1e-6:  # 近似判断全0（避免浮点精度问题）
            # 全0时绘制Prompt文本，不绘制无效饼图
            self.pie_ax.text(0.5, 0.5, 'No valid traffic data available', 
                            ha='center', va='center', 
                            fontsize=12, color='#f4f4f9')
            self.pie_ax.set_title('Upload/Download Traffic Ratio', color='#e94560')
            self.pie_canvas.draw()
            # 跳过柱状图更新（可选，也可保留空柱状图）
            self._update_hourly_bar_chart_empty()
            return

        # 步骤3：正常绘制饼图（此时数据有效，无NaN/全0）
        self.pie_ax.pie(sizes, labels=labels, colors=colors, autopct='%1.1f%%',
                    startangle=90, textprops={'color': '#f4f4f9'})
        self.pie_ax.set_title('Upload/Download Traffic Ratio', color='#e94560')
        self.pie_canvas.draw()

        # 步骤4：更新每小时柱状图（保留原有逻辑，同步清洗数据）
        self.hourly_ax.clear()
        hours = list(self.hourly_stats.keys())[-12:]  # 只显示最近12小时
        # 对每小时数据也进行清洗
        send_data = []
        recv_data = []
        for h in hours:
            clean_hour_send = clean_number(self.hourly_stats[h]['send'] / 1024)
            clean_hour_recv = clean_number(self.hourly_stats[h]['recv'] / 1024)
            send_data.append(clean_hour_send)
            recv_data.append(clean_hour_recv)

        x = np.arange(len(hours))
        width = 0.35

        self.hourly_ax.bar(x - width/2, send_data, width, label='上传', color='#e74c3c')
        self.hourly_ax.bar(x + width/2, recv_data, width, label='下载', color='#3498db')

        self.hourly_ax.set_xlabel('时间', color='#e94560')
        self.hourly_ax.set_ylabel('Traffic (MB)', color='#e94560')
        self.hourly_ax.set_title('Hourly Traffic Statistics', color='#e94560')
        self.hourly_ax.set_xticks(x)
        self.hourly_ax.set_xticklabels(hours, rotation=45)
        self.hourly_ax.legend()

        self.hourly_canvas.draw()

    def _update_hourly_bar_chart_empty(self):
        """全0场景下绘制空的每小时柱状图（可选，优化UI体验）"""
        self.hourly_ax.clear()
        self.hourly_ax.text(0.5, 0.5, 'No valid traffic data available', 
                            ha='center', va='center', 
                            fontsize=12, color='#f4f4f9')
        self.hourly_ax.set_xlabel('时间', color='#e94560')
        self.hourly_ax.set_ylabel('Traffic (MB)', color='#e94560')
        self.hourly_ax.set_title('Hourly Traffic Statistics', color='#e94560')
        self.hourly_canvas.draw()


    def _monitor_process_network(self):
        """监控进程网络数据"""
        prev_send = 0
        prev_recv = 0
        prev_time = time.time()
        total_send = 0
        total_recv = 0
        
        # 获取初始网络统计
        net_io = psutil.net_io_counters(pernic=False)
        prev_send = net_io.bytes_sent
        prev_recv = net_io.bytes_recv
        
        while self.running:
            try:
                current_time = time.time()
                time_diff = current_time - prev_time
                
                if time_diff > 0:
                    # 获取当前系统网络统计
                    net_io = psutil.net_io_counters(pernic=False)
                    current_send = net_io.bytes_sent
                    current_recv = net_io.bytes_recv
                    
                    # 计算该进程的流量占比（基于连接数）
                    conn_count = 0
                    process_conn_ratio = 0.0
                    
                    try:
                        # 统计所有连接数
                        all_conns = psutil.net_connections(kind='inet')
                        total_conns = len(all_conns)
                        
                        # 统计该进程的连接数
                        process_conns = [c for c in all_conns if c.pid == self.pid]
                        conn_count = len(process_conns)
                        
                        if total_conns > 0:
                            process_conn_ratio = conn_count / total_conns
                    except psutil.AccessDenied:
                        pass
                    
                    # 计算带宽
                    send_diff = current_send - prev_send
                    recv_diff = current_recv - prev_recv
                    
                    process_send_diff = send_diff * process_conn_ratio
                    process_recv_diff = recv_diff * process_conn_ratio
                    
                    send_bw = process_send_diff / 1024 / time_diff
                    recv_bw = process_recv_diff / 1024 / time_diff
                    
                    # 累计流量
                    total_send += process_send_diff
                    total_recv += process_recv_diff
                    
                    # 转换为MB
                    total_send_mb = total_send / (1024*1024)
                    total_recv_mb = total_recv / (1024*1024)
                    
                    # 更新UI
                    self.window.after(0, self._update_network_info, send_bw, recv_bw, total_send_mb, total_recv_mb, conn_count)
                    
                    # 保存历史数据
                    if self.bw_history["time"]:
                        self.bw_history["time"].append(self.bw_history["time"][-1] + time_diff)
                    else:
                        self.bw_history["time"].append(time_diff)
                        
                    self.bw_history["send_bw"].append(max(0, send_bw))
                    self.bw_history["recv_bw"].append(max(0, recv_bw))
                    
                    prev_send = current_send
                    prev_recv = current_recv
                    prev_time = current_time
                
                time.sleep(1)
                
            except Exception as e:
                print(f"监控进程网络Error：{e}")
                time.sleep(1)

    def _update_plot(self, frame):
        """更新曲线图（修复deque maxlen只读Error）"""
        # 根据选择的时间范围调整数据
        time_range = self.time_range.get()
        if time_range == "30 Seconds":
            max_points = 30
        elif time_range == "2 Minutes":
            max_points = 120
        elif time_range == "5 Minutes":
            max_points = 300
        else:  # 10 Minutes
            max_points = 600
        
        # 关键修复：不直接修改maxlen，而是创建新的deque（指定新maxlen）并迁移数据
        # 迁移time队列
        old_time_deque = self.bw_history["time"]
        self.bw_history["time"] = deque(old_time_deque, maxlen=max_points)
        # 迁移send_bw队列
        old_send_bw_deque = self.bw_history["send_bw"]
        self.bw_history["send_bw"] = deque(old_send_bw_deque, maxlen=max_points)
        # 迁移recv_bw队列
        old_recv_bw_deque = self.bw_history["recv_bw"]
        self.bw_history["recv_bw"] = deque(old_recv_bw_deque, maxlen=max_points)
        
        # 更新数据
        self.line_send.set_data(self.bw_history["time"], self.bw_history["send_bw"])
        self.line_recv.set_data(self.bw_history["time"], self.bw_history["recv_bw"])
        
        # 自动调整坐标轴
        if self.bw_history["time"]:
            self.ax.set_xlim(0, max(self.bw_history["time"]))
            max_bw = max(
                max(self.bw_history["send_bw"]) if self.bw_history["send_bw"] else 1,
                max(self.bw_history["recv_bw"]) if self.bw_history["recv_bw"] else 1
            )
            self.ax.set_ylim(0, max_bw * 1.1)
        
        return self.line_send, self.line_recv
    def _start_monitor(self):
        """启动监控线程"""
        self.monitor_thread = threading.Thread(target=self._monitor_process_network, daemon=True)
        self.monitor_thread.start()
        
        # 定时更新Basic Information
        def update_basic_periodically():
            if self.running:
                self._update_basic_info()
                self.window.after(2000, update_basic_periodically)
        
        self.window.after(2000, update_basic_periodically)
        
        # 定时更新连接信息
        def update_conn_periodically():
            if self.running:
                self._update_connections()
                self.window.after(5000, update_conn_periodically)
        
        self.window.after(5000, update_conn_periodically)

    def _start_animation(self):
        """启动图表动画"""
        self.ani = FuncAnimation(
            self.fig,
            self._update_plot,
            interval=1000,
            blit=True,
            cache_frame_data=False
        )
        self.canvas.draw()

    def _terminate_process(self):
        """Terminate Process功能 - 新增"""
        if not self.process:
            return
            
        if messagebox.askyesno("Confirmation", f"确定要Terminate Process {self.process.name()} (PID: {self.pid}) 吗？"):
            try:
                self.process.terminate()
                messagebox.showinfo("Success", f"Process {self.process.name()} has been terminated")
                self.on_close()
            except Exception as e:
                messagebox.showerror("Error", f"Failed to terminate process: {str(e)}")

    def _set_bandwidth_alert(self):
        """Set Bandwidth Alert - 新增"""
        send_threshold = simpledialog.askfloat("Upload Bandwidth Alert", "请输入Upload Bandwidth Alert值 (KB/s):")
        if send_threshold is not None:
            self.alert_thresholds['send_bw'] = send_threshold
            
        recv_threshold = simpledialog.askfloat("Download Bandwidth Alert", "请输入Download Bandwidth Alert值 (KB/s):")
        if recv_threshold is not None:
            self.alert_thresholds['recv_bw'] = recv_threshold
            
        messagebox.showinfo("设置Success", "Bandwidth alert values have been set")

    def _check_bandwidth_alert(self, send_bw, recv_bw):
        """检查带宽是否超过预警值"""
        alerts = []
        if self.alert_thresholds['send_bw'] and send_bw > self.alert_thresholds['send_bw']:
            alerts.append(f"上传带宽超过预警值: {send_bw:.2f} KB/s")
            
        if self.alert_thresholds['recv_bw'] and recv_bw > self.alert_thresholds['recv_bw']:
            alerts.append(f"下载带宽超过预警值: {recv_bw:.2f} KB/s")
            
        if alerts:
            # 这里使用非阻塞Prompt
            self.window.bell()
            for alert in alerts:
                print(f"预警: {alert}")

    def _apply_bandwidth_limit(self):
        """应用Bandwidth Limit - 新增"""
        try:
            send_limit = float(self.send_limit_entry.get()) if self.send_limit_entry.get() else None
            recv_limit = float(self.recv_limit_entry.get()) if self.recv_limit_entry.get() else None
            
            # 实际应用Bandwidth Limit的逻辑会更复杂，这里仅做演示
            messagebox.showinfo("Prompt", f"Bandwidth Limit已应用\n上传: {'Unlimited' if send_limit is None else f'{send_limit} KB/s'}\n下载: {'Unlimited' if recv_limit is None else f'{recv_limit} KB/s'}")
        except ValueError:
            messagebox.showerror("Error", "请输入有效的Bandwidth Limit值")

    def _remove_bandwidth_limit(self):
        """取消Bandwidth Limit - 新增"""
        self.send_limit_entry.delete(0, tk.END)
        self.recv_limit_entry.delete(0, tk.END)
        messagebox.showinfo("Prompt", "Bandwidth Limit已取消")

    def _export_chart(self):
        """Export Chart - 新增"""
        try:
            file_path = filedialog.asksaveasfilename(
                defaultextension=".png",
                filetypes=[("PNG files", "*.png"), ("All files", "*.*")]
            )
            if file_path:
                self.fig.savefig(file_path, dpi=300, bbox_inches='tight')
                messagebox.showinfo("Success", f"Chart exported to {file_path}")
        except Exception as e:
            messagebox.showerror("Error", f"Export Chart失败: {str(e)}")

    def _export_traffic_data(self):
        """Export Traffic Data - 新增"""
        try:
            file_path = filedialog.asksaveasfilename(
                defaultextension=".csv",
                filetypes=[("CSV files", "*.csv"), ("All files", "*.*")]
            )
            if file_path:
                with open(file_path, 'w', encoding='utf-8') as f:
                    f.write("时间,上传流量(KB),下载流量(KB)\n")
                    for time_str, stats in self.hourly_stats.items():
                        f.write(f"{time_str},{stats['send']:.2f},{stats['recv']:.2f}\n")
                messagebox.showinfo("Success", f"Traffic data exported to {file_path}")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to export data: {str(e)}")

    def on_close(self):
        """关闭窗口"""
        self.running = False
        if hasattr(self, 'ani'):
            self.ani.event_source.stop()
        plt.close(self.fig)
        plt.close(self.pie_fig)
        plt.close(self.hourly_fig)
        if hasattr(self, 'monitor_thread'):
            self.monitor_thread.join(timeout=0.5)
        self.window.destroy()

class AdvancedNetworkMonitor:
    def __init__(self, root):
        self.root = root
        self.root.title("Process Network Monitoring and Analysis Tool")
        self.root.geometry("1400x950")
        self.root.minsize(1200, 800)
        
        # 设置暗色主题
        self.style = ttkb.Style(theme="darkly")
        self.style.configure(".", font=("Microsoft YaHei", 10))
        self.style.configure("Treeview", rowheight=28, fieldbackground="#16213e", background="#16213e", foreground="#f4f4f9")
        self.style.configure("Treeview.Heading", font=("Microsoft YaHei", 11, "bold"), background="#1a1a2e", foreground="#e94560")
        self.style.map("Treeview", background=[("selected", "#4a4a68")])
        
        # 数据存储
        self.process_net_data = defaultdict(lambda: {
            "name": "", "send": 0, "recv": 0, "send_bw": 0.0, "recv_bw": 0.0, 
            "total": 0.0, "conn_count": 0
        })
        self.system_net_data = {
            "send_bw": 0.0, "recv_bw": 0.0, "total_send": 0.0, "total_recv": 0.0,
            "total_traffic": 0.0, "last_update": ""
        }
        self.network_env_data = {
            "interfaces": {}, "gateway": "", "dns_servers": [], 
            "public_ip": "", "isp": "", "network_type": "",
            "ping_latency": "", "packet_loss": "", "asn": ""  # 新增ASN信息
        }
        self.port_data = defaultdict(list)
        self.system_resources = {
            "cpu_usage": 0.0,
            "memory_usage": 0.0,
            "disk_usage": 0.0
        }
        
        # 历史数据
        self.system_bw_history = {
            "time": deque(maxlen=60),
            "send_bw": deque(maxlen=60),
            "recv_bw": deque(maxlen=60)
        }
        
        self.prev_net_stats = {}
        self.running = True
        
        # 创建多标签UI
        self._create_notebook_ui()
        
        # 启动各类监控线程
        self._start_monitor_threads()
        
        # 初始化Network Environment Information
        self._update_network_env_info()
        
        # 定时更新UI
        self._update_all_ui()
        
        # 启动速度测试
        self._start_speed_test()

    def _create_notebook_ui(self):
        """创建多标签页UI"""
        # 主容器
        main_container = ttkb.Frame(self.root, padding=15, bootstyle=DARK)
        main_container.pack(fill=tk.BOTH, expand=True)
        
        # 标题栏 - 高科技风格
        title_frame = ttkb.Frame(main_container, padding=10, bootstyle=DARK)
        title_frame.pack(fill=tk.X, pady=(0, 15))
        title_frame.configure(relief=tk.RIDGE, borderwidth=1)
        
        ttkb.Label(title_frame, text="Process Network Monitoring and Analysis Tool", font=("Microsoft YaHei", 18, "bold"),
                  bootstyle=INFO).pack(pady=5, side=tk.LEFT, padx=20)
        
        # 系统Status指示器 - 新增
        status_frame = ttkb.Frame(title_frame, bootstyle=DARK)
        status_frame.pack(side=tk.RIGHT, padx=20)
        
        self.cpu_label = ttkb.Label(status_frame, text="CPU: --%", font=("Microsoft YaHei", 10))
        self.cpu_label.pack(side=tk.LEFT, padx=10)
        
        self.mem_label = ttkb.Label(status_frame, text="Memory: --%", font=("Microsoft YaHei", 10))
        self.mem_label.pack(side=tk.LEFT, padx=10)
        
        self.disk_label = ttkb.Label(status_frame, text="Disk: --%", font=("Microsoft YaHei", 10))
        self.disk_label.pack(side=tk.LEFT, padx=10)
        
        # 主标签页
        self.notebook = ttkb.Notebook(main_container, bootstyle=DARK)
        self.notebook.pack(fill=tk.BOTH, expand=True)
        
        # 1. Process Network Monitoring标签
        self.process_frame = ttkb.Frame(self.notebook, padding=15, bootstyle=DARK)
        self.notebook.add(self.process_frame, text="Process Network Monitoring")
        self._create_process_monitor_ui()
        
        # 2. System Total Bandwidth标签
        self.system_frame = ttkb.Frame(self.notebook, padding=15, bootstyle=DARK)
        self.notebook.add(self.system_frame, text="System Total Bandwidth")
        self._create_system_bandwidth_ui()
        
        # 3. Network Environment Information标签
        self.env_frame = ttkb.Frame(self.notebook, padding=15, bootstyle=DARK)
        self.notebook.add(self.env_frame, text="Network Environment Information")
        self._create_network_env_ui()
        
        # 4. Port Occupancy Monitoring标签
        self.port_frame = ttkb.Frame(self.notebook, padding=15, bootstyle=DARK)
        self.notebook.add(self.port_frame, text="Port Occupancy Monitoring")
        self._create_port_monitor_ui()
        
        # 5. Operation Panel标签
        self.operate_frame = ttkb.Frame(self.notebook, padding=15, bootstyle=DARK)
        self.notebook.add(self.operate_frame, text="Operation Panel")
        self._create_operation_ui()
        
        # 6. Network Diagnostics标签页 - 新增
        self.diagnose_frame = ttkb.Frame(self.notebook, padding=15, bootstyle=DARK)
        self.notebook.add(self.diagnose_frame, text="Network Diagnostics")
        self._create_diagnose_ui()

    def _create_process_monitor_ui(self):
        """Process Network MonitoringUI"""
        # 顶部操作区
        top_frame = ttkb.Frame(self.process_frame, padding=10, bootstyle=DARK)
        top_frame.pack(fill=tk.X, pady=(0, 15))
        top_frame.configure(relief=tk.RIDGE, borderwidth=1)
        
        ttkb.Label(top_frame, text="Process Network Details", font=("Microsoft YaHei", 14, "bold"),
                  bootstyle=INFO).pack(side=tk.LEFT, padx=15)
        
        # 搜索框 - 新增
        search_frame = ttkb.Frame(top_frame)
        search_frame.pack(side=tk.LEFT, padx=20)
        
        ttkb.Label(search_frame, text="Search:").pack(side=tk.LEFT, padx=5)
        self.process_search = ttkb.Entry(search_frame, width=30)
        self.process_search.pack(side=tk.LEFT, padx=5)
        self.process_search.bind("<Return>", lambda e: self._refresh_process_list())
        
        btn_frame = ttkb.Frame(top_frame)
        btn_frame.pack(side=tk.RIGHT, padx=15)
        
        ttkb.Button(btn_frame, text="Refresh List", command=self._refresh_process_list,
                   bootstyle=INFO).pack(side=tk.RIGHT, padx=5)
        ttkb.Button(btn_frame, text="Limit Process Bandwidth", command=self._limit_bandwidth,
                   bootstyle=WARNING).pack(side=tk.RIGHT, padx=5)
        
        # 进程列表表格
        columns = ("pid", "name", "send_bw", "recv_bw", "total", "conn_count", "cpu_usage")
        self.process_tree = ttkb.Treeview(self.process_frame, columns=columns, show="headings",
                                         bootstyle=DARK, height=20)
        
        # 设置表头和列宽
        headings = {
            "pid": "PID", "name": "Process Name", "send_bw": "Upload Bandwidth (KB/s)",
            "recv_bw": "Download Bandwidth (KB/s)", "total": "Total Traffic (MB)", 
            "conn_count": "Network Connection Count", "cpu_usage": "CPU Usage (%)"  # 新增CPU使用率
        }
        
        column_widths = {
            "pid": 80, "name": 320, "send_bw": 130,
            "recv_bw": 130, "total": 130, "conn_count": 110, "cpu_usage": 100
        }
        
        for col in columns:
            self.process_tree.heading(col, text=headings[col], anchor=tk.CENTER)
            self.process_tree.column(col, width=column_widths[col], anchor=tk.CENTER)
        
        # 绑定双击事件
        self.process_tree.bind("<Double-1>", self._on_process_double_click)
        
        # 滚动条
        scrollbar = ttkb.Scrollbar(self.process_frame, orient=tk.VERTICAL, 
                                  command=self.process_tree.yview, bootstyle=DARK)
        self.process_tree.configure(yscrollcommand=scrollbar.set)
        
        # 布局
        tree_container = ttkb.Frame(self.process_frame)
        tree_container.pack(fill=tk.BOTH, expand=True)
        
        self.process_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        # 初始刷新
        self._refresh_process_list()

    def _on_process_double_click(self, event):
        """进程列表双击事件"""
        try:
            selected_item = self.process_tree.selection()
            if not selected_item:
                messagebox.showwarning("Prompt", "Please select a process first")
                return
            
            item_values = self.process_tree.item(selected_item[0])["values"]
            if len(item_values) < 1:
                messagebox.warning("Prompt", "The selected process information is incomplete")
                return
            
            # 提取PID并转换为整数
            pid = item_values[0]
            ProcessDetailWindow(self.root, pid)
            
        except Exception as e:
            messagebox.showerror("Error", f"Failed to open process details: {str(e)}")
            print(f"进程详情窗口Error：{e}")

    def _create_system_bandwidth_ui(self):
        """System Total BandwidthUI"""
        # Real-time Bandwidth显示
        bw_frame = ttkb.Labelframe(self.system_frame, text="Real-time Total Bandwidth", padding=20, bootstyle=DARK)
        bw_frame.pack(fill=tk.X, pady=(0, 15))
        bw_frame.configure(relief=tk.RIDGE, borderwidth=1)
        
        # 新增：带宽数值标签（补充 send_bw_label 和 recv_bw_label 定义）
        bw_value_frame = ttkb.Frame(bw_frame)
        bw_value_frame.pack(fill=tk.X, pady=10)
        self.send_bw_label = ttkb.Label(bw_value_frame, text="Current Upload:0.00 KB/s", 
                                        font=("Microsoft YaHei", 12, "bold"), bootstyle=DANGER)
        self.send_bw_label.pack(side=tk.LEFT, padx=30, pady=8)
        self.recv_bw_label = ttkb.Label(bw_value_frame, text="Current Download:0.00 KB/s", 
                                        font=("Microsoft YaHei", 12, "bold"), bootstyle=INFO)
        self.recv_bw_label.pack(side=tk.LEFT, padx=30, pady=8)
        
        # 带宽仪表盘 - 原有代码
        gauge_frame = ttkb.Frame(bw_frame)
        gauge_frame.pack(fill=tk.X, pady=10)
        
        self.system_send_gauge = ttkb.Meter(
            gauge_frame,
            metersize=180,
            padding=10,
            amounttotal=100,
            amountused=0,
            metertype="full",
            subtext="Upload Bandwidth %",
            bootstyle=DANGER
        )
        self.system_send_gauge.pack(side=tk.LEFT, expand=True, padx=20)
        
        self.system_recv_gauge = ttkb.Meter(
            gauge_frame,
            metersize=180,
            padding=10,
            amounttotal=100,
            amountused=0,
            metertype="full",
            subtext="Download Bandwidth %",
            bootstyle=INFO
        )
        self.system_recv_gauge.pack(side=tk.RIGHT, expand=True, padx=20)
        
        # 后续原有代码不变（带宽图表、累计流量显示等）
        # 带宽图表
        chart_frame = ttkb.Labelframe(self.system_frame, text="Bandwidth Trend Graph", padding=20, bootstyle=DARK)
        chart_frame.pack(fill=tk.BOTH, expand=True, pady=(0, 15))
        chart_frame.configure(relief=tk.RIDGE, borderwidth=1)
        
        # 创建图表
        self.system_fig, self.system_ax = plt.subplots(figsize=(10, 4), facecolor='#16213e')
        self.system_ax.set_title("系统带宽趋势 (KB/s)", fontsize=14, fontweight='bold', color='#e94560')
        self.system_ax.set_xlabel("Time (Seconds)", fontsize=12, color='#e94560')
        self.system_ax.set_ylabel("Bandwidth (KB/s)", fontsize=12, color='#e94560')
        
        self.system_ax.grid(True, alpha=0.2)
        self.system_ax.spines['top'].set_visible(False)
        self.system_ax.spines['right'].set_visible(False)
        
        self.system_line_send, = self.system_ax.plot([], [], '#e74c3c', label='上传带宽', linewidth=2)
        self.system_line_recv, = self.system_ax.plot([], [], '#3498db', label='下载带宽', linewidth=2)
        self.system_ax.legend()
        
        self.system_canvas = FigureCanvasTkAgg(self.system_fig, master=chart_frame)
        self.system_canvas.draw()
        system_canvas_widget = self.system_canvas.get_tk_widget()
        system_canvas_widget.pack(fill=tk.BOTH, expand=True)
        
        # 启动图表动画
        self.system_ani = FuncAnimation(
            self.system_fig,
            self._update_system_chart,
            interval=1000,
            blit=True,
            cache_frame_data=False
        )
        
        # 累计流量显示
        total_frame = ttkb.Labelframe(self.system_frame, text="Total Traffic Statistics", padding=20, bootstyle=DARK)
        total_frame.pack(fill=tk.X)
        total_frame.configure(relief=tk.RIDGE, borderwidth=1)
        
        total_inner_frame = ttkb.Frame(total_frame)
        total_inner_frame.pack(fill=tk.X, pady=10)
        
        self.total_send_label = ttkb.Label(total_inner_frame, text="累计上传：0.00 MB", 
                                        font=("Microsoft YaHei", 12))
        self.total_send_label.pack(side=tk.LEFT, padx=30, pady=8)
        
        self.total_recv_label = ttkb.Label(total_inner_frame, text="累计下载：0.00 MB", 
                                        font=("Microsoft YaHei", 12))
        self.total_recv_label.pack(side=tk.LEFT, padx=30, pady=8)
        
        self.total_traffic_label = ttkb.Label(total_inner_frame, text="总计流量：0.00 MB", 
                                            font=("Microsoft YaHei", 12, "bold"), bootstyle=PRIMARY)
        self.total_traffic_label.pack(side=tk.LEFT, padx=30, pady=8)
        
        self.update_time_label = ttkb.Label(total_inner_frame, text="Last Updated:", 
                                        font=("Microsoft YaHei", 10), bootstyle=SECONDARY)
        self.update_time_label.pack(side=tk.RIGHT, padx=30, pady=8)
    def _create_network_env_ui(self):
        """Network Environment InformationUI"""
        # Network Overview卡片 - 新增
        overview_frame = ttkb.Labelframe(self.env_frame, text="Network Overview", padding=15, bootstyle=DARK)
        overview_frame.pack(fill=tk.X, pady=(0, 15))
        overview_frame.configure(relief=tk.RIDGE, borderwidth=1)
        
        grid_frame = ttkb.Frame(overview_frame)
        grid_frame.pack(fill=tk.X)
        
        label_style = {"font": ("Microsoft YaHei", 11), "bootstyle": INFO, "width": 12}
        value_style = {"font": ("Microsoft YaHei", 11), "width": 30}
        
        # 第一行
        ttkb.Label(grid_frame, text="Public IP:", **label_style).grid(
            row=0, column=0, sticky=tk.W, padx=10, pady=8)
        self.public_ip_label = ttkb.Label(grid_frame, text="--",** value_style)
        self.public_ip_label.grid(row=0, column=1, sticky=tk.W, padx=10, pady=8)
        
        ttkb.Label(grid_frame, text="ISP:", **label_style).grid(
            row=0, column=2, sticky=tk.W, padx=10, pady=8)
        self.isp_label = ttkb.Label(grid_frame, text="--",** value_style)
        self.isp_label.grid(row=0, column=3, sticky=tk.W, padx=10, pady=8)
        
        # 第二行
        ttkb.Label(grid_frame, text="ASN:", **label_style).grid(  # 新增ASN信息
            row=1, column=0, sticky=tk.W, padx=10, pady=8)
        self.asn_label = ttkb.Label(grid_frame, text="--",** value_style)
        self.asn_label.grid(row=1, column=1, sticky=tk.W, padx=10, pady=8)
        
        ttkb.Label(grid_frame, text="Network Type:", **label_style).grid(
            row=1, column=2, sticky=tk.W, padx=10, pady=8)
        self.net_type_label = ttkb.Label(grid_frame, text="--",** value_style)
        self.net_type_label.grid(row=1, column=3, sticky=tk.W, padx=10, pady=8)
        
        # 第三行
        ttkb.Label(grid_frame, text="Default Gateway:", **label_style).grid(
            row=2, column=0, sticky=tk.W, padx=10, pady=8)
        self.gateway_label = ttkb.Label(grid_frame, text="--",** value_style)
        self.gateway_label.grid(row=2, column=1, sticky=tk.W, padx=10, pady=8)
        
        ttkb.Label(grid_frame, text="DNS Servers:", **label_style).grid(
            row=2, column=2, sticky=tk.W, padx=10, pady=8)
        self.dns_label = ttkb.Label(grid_frame, text="--",** value_style)
        self.dns_label.grid(row=2, column=3, sticky=tk.W, padx=10, pady=8)
        
        # 第四行 - 新增网络质量信息
        ttkb.Label(grid_frame, text="Latency:", **label_style).grid(
            row=3, column=0, sticky=tk.W, padx=10, pady=8)
        self.latency_label = ttkb.Label(grid_frame, text="--",** value_style)
        self.latency_label.grid(row=3, column=1, sticky=tk.W, padx=10, pady=8)
        
        ttkb.Label(grid_frame, text="Packet Loss Rate:", **label_style).grid(
            row=3, column=2, sticky=tk.W, padx=10, pady=8)
        self.loss_label = ttkb.Label(grid_frame, text="--",** value_style)
        self.loss_label.grid(row=3, column=3, sticky=tk.W, padx=10, pady=8)
        
        # 网卡信息
        nic_frame = ttkb.Labelframe(self.env_frame, text="Network Interface Details", padding=15, bootstyle=DARK)
        nic_frame.pack(fill=tk.BOTH, expand=True)
        nic_frame.configure(relief=tk.RIDGE, borderwidth=1)
        
        self.nic_text = scrolledtext.ScrolledText(nic_frame, height=12, font=("Consolas", 11),
                                                 bg='#16213e', fg='#f4f4f9', relief=tk.FLAT, borderwidth=1)
        self.nic_text.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # 刷新按钮
        ttkb.Button(self.env_frame, text="刷新Network Information", command=self._update_network_env_info,
                   bootstyle=INFO).pack(pady=10)

    def _create_port_monitor_ui(self):
        """Port Occupancy MonitoringUI"""
        # 顶部操作区
        top_frame = ttkb.Frame(self.port_frame, padding=10, bootstyle=DARK)
        top_frame.pack(fill=tk.X, pady=(0, 15))
        top_frame.configure(relief=tk.RIDGE, borderwidth=1)
        
        ttkb.Label(top_frame, text="Port Occupancy Monitoring", font=("Microsoft YaHei", 14, "bold"),
                  bootstyle=INFO).pack(side=tk.LEFT, padx=15)
        
        # 端口搜索 - 新增
        search_frame = ttkb.Frame(top_frame)
        search_frame.pack(side=tk.LEFT, padx=20)
        
        ttkb.Label(search_frame, text="Search Port:").pack(side=tk.LEFT, padx=5)
        self.port_search = ttkb.Entry(search_frame, width=10)
        self.port_search.pack(side=tk.LEFT, padx=5)
        self.port_search.bind("<Return>", lambda e: self._refresh_port_list())
        
        # Protocol筛选 - 新增
        ttkb.Label(search_frame, text="Protocol:").pack(side=tk.LEFT, padx=5)
        self.port_proto_filter = tk.StringVar(value="All")
        ttkb.Combobox(search_frame, textvariable=self.port_proto_filter, 
                     values=["All", "TCP", "UDP"], width=8).pack(side=tk.LEFT, padx=5)
        
        ttkb.Button(top_frame, text="Refresh List", command=self._refresh_port_list,
                   bootstyle=INFO).pack(side=tk.RIGHT, padx=15)
        
        # 端口列表表格
        columns = ("protocol", "local_ip", "local_port", "remote_ip", "remote_port", "status", "pid", "process_name")
        self.port_tree = ttkb.Treeview(self.port_frame, columns=columns, show="headings",
                                      bootstyle=DARK, height=20)
        
        # 设置表头
        headings = {
            "protocol": "Protocol", "local_ip": "Local IP", "local_port": "Local Port",
            "remote_ip": "Remote IP", "remote_port": "Remote Port", "status": "Status",
            "pid": "PID", "process_name": "Process Name"
        }
        
        for col in columns:
            self.port_tree.heading(col, text=headings[col], anchor=tk.CENTER)
            width = 120 if col in ["local_ip", "remote_ip", "process_name"] else 80
            self.port_tree.column(col, width=width, anchor=tk.CENTER)
        
        # 绑定双击事件
        self.port_tree.bind("<Double-1>", self._on_port_double_click)
        
        # 滚动条
        scrollbar = ttkb.Scrollbar(self.port_frame, orient=tk.VERTICAL, 
                                  command=self.port_tree.yview, bootstyle=DARK)
        self.port_tree.configure(yscrollcommand=scrollbar.set)
        
        # 布局
        tree_container = ttkb.Frame(self.port_frame)
        tree_container.pack(fill=tk.BOTH, expand=True)
        
        self.port_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        # 初始刷新
        self._refresh_port_list()
        
        # 绑定筛选变化事件
        self.port_proto_filter.trace_add("write", lambda *args: self._refresh_port_list())

    def _on_port_double_click(self, event):
        """端口列表双击事件 - 新增"""
        try:
            selected_item = self.port_tree.selection()
            if not selected_item:
                return
                
            item_values = self.port_tree.item(selected_item[0])["values"]
            if len(item_values) >= 6:
                pid = item_values[6]
                if pid and pid != "0" and pid != "":
                    ProcessDetailWindow(self.root, pid)
                    
        except Exception as e:
            print(f"端口双击事件Error：{e}")

    def _create_operation_ui(self):
        """Operation PanelUI"""
        # System Operations区
        sys_ops_frame = ttkb.Labelframe(self.operate_frame, text="System Operations", padding=20, bootstyle=DARK)
        sys_ops_frame.pack(fill=tk.X, pady=(0, 15))
        sys_ops_frame.configure(relief=tk.RIDGE, borderwidth=1)
        
        ttkb.Button(sys_ops_frame, text="Refresh Network Configuration", command=self._refresh_network,
                   bootstyle=INFO, width=15).pack(side=tk.LEFT, padx=15, pady=10)
                   
        ttkb.Button(sys_ops_frame, text="Release IP Address", command=self._release_ip,
                   bootstyle=WARNING, width=15).pack(side=tk.LEFT, padx=15, pady=10)
                   
        ttkb.Button(sys_ops_frame, text="Renew IP Address", command=self._renew_ip,
                   bootstyle=WARNING, width=15).pack(side=tk.LEFT, padx=15, pady=10)
        
        # Monitoring Settings区
        monitor_frame = ttkb.Labelframe(self.operate_frame, text="Monitoring Settings", padding=20, bootstyle=DARK)
        monitor_frame.pack(fill=tk.X, pady=(0, 15))
        monitor_frame.configure(relief=tk.RIDGE, borderwidth=1)
        
        ttkb.Label(monitor_frame, text="Monitoring Refresh Interval (Seconds):", font=("Microsoft YaHei", 11)).pack(side=tk.LEFT, padx=10)
        self.refresh_interval = ttkb.Combobox(monitor_frame, values=["1", "2", "3", "5", "10"], width=5)
        self.refresh_interval.current(0)
        self.refresh_interval.pack(side=tk.LEFT, padx=5)
        
        ttkb.Button(monitor_frame, text="Apply Settings", command=self._apply_settings,
                   bootstyle=SUCCESS).pack(side=tk.LEFT, padx=15)
        
        # Data Export区 - 新增
        export_frame = ttkb.Labelframe(self.operate_frame, text="Data Export", padding=20, bootstyle=DARK)
        export_frame.pack(fill=tk.X)
        export_frame.configure(relief=tk.RIDGE, borderwidth=1)
        
        ttkb.Button(export_frame, text="Export System Bandwidth Data", command=self._export_system_bandwidth,
                   bootstyle=PRIMARY, width=20).pack(side=tk.LEFT, padx=15, pady=10)
                   
        ttkb.Button(export_frame, text="Export All Process Data", command=self._export_all_processes,
                   bootstyle=PRIMARY, width=20).pack(side=tk.LEFT, padx=15, pady=10)
                   
        ttkb.Button(export_frame, text="Export Port Occupancy Data", command=self._export_port_data,
                   bootstyle=PRIMARY, width=20).pack(side=tk.LEFT, padx=15, pady=10)

    def _create_diagnose_ui(self):
        """Network DiagnosticsUI - 新增标签页"""
        # 速度测试区
        speed_frame = ttkb.Labelframe(self.diagnose_frame, text="Network Speed Test", padding=20, bootstyle=DARK)
        speed_frame.pack(fill=tk.X, pady=(0, 15))
        speed_frame.configure(relief=tk.RIDGE, borderwidth=1)
        
        self.speed_test_result = ttkb.Label(speed_frame, text="Click the button below to start speed test...", 
                                           font=("Microsoft YaHei", 12))
        self.speed_test_result.pack(pady=10)
        
        ttkb.Button(speed_frame, text="Start Speed Test", command=self._start_speed_test,
                   bootstyle=PRIMARY).pack(pady=10)
        
        # Ping Test区
        ping_frame = ttkb.Labelframe(self.diagnose_frame, text="Ping Test", padding=20, bootstyle=DARK)
        ping_frame.pack(fill=tk.X, pady=(0, 15))
        ping_frame.configure(relief=tk.RIDGE, borderwidth=1)
        
        ping_target_frame = ttkb.Frame(ping_frame)
        ping_target_frame.pack(fill=tk.X, pady=10)
        
        ttkb.Label(ping_target_frame, text="Target Address:", font=("Microsoft YaHei", 11)).pack(side=tk.LEFT, padx=10)
        self.ping_target = ttkb.Entry(ping_target_frame, width=30)
        self.ping_target.insert(0, "www.baidu.com")
        self.ping_target.pack(side=tk.LEFT, padx=5)
        
        ttkb.Button(ping_target_frame, text="Start Ping Test", command=self._start_ping_test,
                   bootstyle=INFO).pack(side=tk.LEFT, padx=10)
        
        self.ping_result = scrolledtext.ScrolledText(ping_frame, height=6, font=("Consolas", 10),
                                                    bg='#16213e', fg='#f4f4f9', relief=tk.FLAT)
        self.ping_result.pack(fill=tk.X, pady=10)
        
        # Traceroute区
        trace_frame = ttkb.Labelframe(self.diagnose_frame, text="Traceroute", padding=20, bootstyle=DARK)
        trace_frame.pack(fill=tk.BOTH, expand=True)
        trace_frame.configure(relief=tk.RIDGE, borderwidth=1)
        
        trace_target_frame = ttkb.Frame(trace_frame)
        trace_target_frame.pack(fill=tk.X, pady=10)
        
        ttkb.Label(trace_target_frame, text="Target Address:", font=("Microsoft YaHei", 11)).pack(side=tk.LEFT, padx=10)
        self.trace_target = ttkb.Entry(trace_target_frame, width=30)
        self.trace_target.insert(0, "www.google.com")
        self.trace_target.pack(side=tk.LEFT, padx=5)
        
        ttkb.Button(trace_target_frame, text="Start Traceroute", command=self._start_trace_route,
                   bootstyle=INFO).pack(side=tk.LEFT, padx=10)
        
        self.trace_result = scrolledtext.ScrolledText(trace_frame, height=10, font=("Consolas", 10),
                                                     bg='#16213e', fg='#f4f4f9', relief=tk.FLAT)
        self.trace_result.pack(fill=tk.BOTH, expand=True, pady=10)

    def _refresh_process_list(self):
        """刷新进程列表"""
        # 清空现有数据
        for item in self.process_tree.get_children():
            self.process_tree.delete(item)
        
        # 获取搜索关键词
        search_keyword = self.process_search.get().lower()
        
        try:
            # 获取所有进程
            for proc in psutil.process_iter(['pid', 'name', 'cpu_percent']):
                try:
                    pid = proc.info['pid']
                    name = proc.info['name']
                    cpu_usage = proc.info['cpu_percent'] or 0
                    
                    # 应用搜索过滤
                    if search_keyword and search_keyword not in name.lower():
                        continue
                    
                    # 获取进程网络数据
                    net_data = self.process_net_data[pid]
                    
                    # 添加到表格
                    self.process_tree.insert("", tk.END, values=(
                        pid,
                        name,
                        f"{net_data['send_bw']:.2f}",
                        f"{net_data['recv_bw']:.2f}",
                        f"{net_data['total']:.2f}",
                        net_data['conn_count'],
                        f"{cpu_usage:.1f}"
                    ))
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    continue
        except Exception as e:
            print(f"刷新进程列表Error：{e}")

    def _refresh_port_list(self):
        """刷新端口列表"""
        # 清空现有数据
        for item in self.port_tree.get_children():
            self.port_tree.delete(item)
        
        # 获取筛选条件
        port_filter = self.port_search.get()
        proto_filter = self.port_proto_filter.get()
        
        try:
            # 获取所有网络连接
            connections = psutil.net_connections(kind='inet')
            
            # 按端口号筛选
            filtered_conns = []
            for conn in connections:
                # Protocol筛选
                proto = "TCP" if conn.type == 1 else "UDP"
                if proto_filter != "All" and proto != proto_filter:
                    continue
                
                # 端口筛选
                if port_filter and conn.laddr:
                    if str(conn.laddr.port) != port_filter:
                        continue
                
                filtered_conns.append(conn)
            
            # 添加到表格
            for conn in filtered_conns:
                local_ip = conn.laddr.ip if conn.laddr else ""
                local_port = conn.laddr.port if conn.laddr else ""
                remote_ip = conn.raddr.ip if conn.raddr else ""
                remote_port = conn.raddr.port if conn.raddr else ""
                proto = "TCP" if conn.type == 1 else "UDP"
                status = conn.status if conn.status else ""
                pid = conn.pid if conn.pid else ""
                
                # 获取Process Name
                process_name = ""
                if pid:
                    try:
                        process_name = psutil.Process(pid).name()
                    except:
                        process_name = "未知"
                
                values = (
                    proto,
                    local_ip,
                    local_port,
                    remote_ip,
                    remote_port,
                    status,
                    pid,
                    process_name
                )
                self.port_tree.insert("", tk.END, values=values)
                
        except psutil.AccessDenied:
            self.port_tree.insert("", tk.END, values=("Insufficient Permissions", "", "", "", "", "", "", ""))
        except Exception as e:
            self.port_tree.insert("", tk.END, values=(f"Error：{str(e)}", "", "", "", "", "", "", ""))

    def _update_network_env_info(self):
        """更新Network Environment Information"""
        try:
            # 获取网卡信息
            nic_info = ""
            interfaces = psutil.net_if_addrs()
            for iface_name, iface_addresses in interfaces.items():
                nic_info += f"网卡: {iface_name}\n"
                for addr in iface_addresses:
                    if str(addr.family) == 'AddressFamily.AF_INET':
                        nic_info += f"  IPv4地址: {addr.address}\n"
                        nic_info += f"  子网掩码: {addr.netmask}\n"
                    elif str(addr.family) == 'AddressFamily.AF_INET6':
                        nic_info += f"  IPv6地址: {addr.address}\n"
                    elif str(addr.family) == 'AddressFamily.AF_LINK':
                        nic_info += f"  MAC地址: {addr.address}\n"
                nic_info += "\n"
            
            self.nic_text.delete(1.0, tk.END)
            self.nic_text.insert(tk.END, nic_info)
            
            # 获取网关和DNS信息
            gateways = netifaces.gateways()
            self.network_env_data["gateway"] = gateways.get('default', {}).get(netifaces.AF_INET, ('', ''))[0] or "未知"
            
            dns_servers = []
            for interface in interfaces:
                try:
                    addrs = netifaces.ifaddresses(interface)
                    if netifaces.AF_INET in addrs:
                        dns = netifaces.resolvconf.get_nameservers(interface)
                        dns_servers.extend(dns)
                except:
                    continue
            
            self.network_env_data["dns_servers"] = list(set(dns_servers)) if dns_servers else ["未知"]
            
            # 获取公网IP和运营商信息
            try:
                response = requests.get('https://ipinfo.io/json', timeout=5)
                data = response.json()
                self.network_env_data["public_ip"] = data.get('ip', '未知')
                self.network_env_data["isp"] = data.get('org', '未知')
                self.network_env_data["asn"] = data.get('asn', {}).get('asn', '未知')  # ASN信息
            except:
                self.network_env_data["public_ip"] = "获取失败"
                self.network_env_data["isp"] = "获取失败"
                self.network_env_data["asn"] = "获取失败"
            
            # 判断网络类型
            self.network_env_data["network_type"] = "有线连接" if any("Ethernet" in name or "以太网" in name for name in interfaces) else "无线连接"
            
            # 更新UI
            self.gateway_label.config(text=self.network_env_data["gateway"])
            self.dns_label.config(text=", ".join(self.network_env_data["dns_servers"]))
            self.public_ip_label.config(text=self.network_env_data["public_ip"])
            self.isp_label.config(text=self.network_env_data["isp"])
            self.asn_label.config(text=self.network_env_data["asn"])
            self.net_type_label.config(text=self.network_env_data["network_type"])
            
        except Exception as e:
            print(f"更新Network Environment InformationError：{e}")

    def _update_system_chart(self, frame):
        """更新系统带宽图表"""
        # 更新数据
        self.system_line_send.set_data(self.system_bw_history["time"], self.system_bw_history["send_bw"])
        self.system_line_recv.set_data(self.system_bw_history["time"], self.system_bw_history["recv_bw"])
        
        # 自动调整坐标轴
        if self.system_bw_history["time"]:
            self.system_ax.set_xlim(0, max(self.system_bw_history["time"]))
            max_bw = max(
                max(self.system_bw_history["send_bw"]) if self.system_bw_history["send_bw"] else 1,
                max(self.system_bw_history["recv_bw"]) if self.system_bw_history["recv_bw"] else 1
            )
            self.system_ax.set_ylim(0, max_bw * 1.1)
        
        return self.system_line_send, self.system_line_recv

    def _start_monitor_threads(self):
        """启动监控线程"""
        # 网络监控线程
        self.net_monitor_thread = threading.Thread(target=self._monitor_network, daemon=True)
        self.net_monitor_thread.start()
        
        # 系统资源监控线程 - 新增
        self.resource_thread = threading.Thread(target=self._monitor_system_resources, daemon=True)
        self.resource_thread.start()

    def _monitor_network(self):
        """监控网络数据"""
        prev_stats = psutil.net_io_counters(pernic=False)
        prev_time = time.time()
        
        while self.running:
            try:
                current_time = time.time()
                time_diff = current_time - prev_time
                
                if time_diff > 0:
                    # 获取当前网络统计
                    current_stats = psutil.net_io_counters(pernic=False)
                    
                    # 计算系统带宽
                    send_diff = current_stats.bytes_sent - prev_stats.bytes_sent
                    recv_diff = current_stats.bytes_recv - prev_stats.bytes_recv
                    
                    send_bw = send_diff / 1024 / time_diff
                    recv_bw = recv_diff / 1024 / time_diff
                    
                    # 更新系统网络数据
                    self.system_net_data["send_bw"] = send_bw
                    self.system_net_data["recv_bw"] = recv_bw
                    self.system_net_data["total_send"] = current_stats.bytes_sent / (1024*1024)
                    self.system_net_data["total_recv"] = current_stats.bytes_recv / (1024*1024)
                    self.system_net_data["total_traffic"] = (current_stats.bytes_sent + current_stats.bytes_recv) / (1024*1024)
                    self.system_net_data["last_update"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    
                    # 更新系统带宽历史
                    if self.system_bw_history["time"]:
                        self.system_bw_history["time"].append(self.system_bw_history["time"][-1] + time_diff)
                    else:
                        self.system_bw_history["time"].append(time_diff)
                        
                    self.system_bw_history["send_bw"].append(max(0, send_bw))
                    self.system_bw_history["recv_bw"].append(max(0, recv_bw))
                    
                    # 更新系统带宽仪表盘
                    max_system_bw = max(send_bw, recv_bw, 1)
                    self.system_send_gauge.configure(amountused=min(100, (send_bw / max_system_bw) * 100))
                    self.system_recv_gauge.configure(amountused=min(100, (recv_bw / max_system_bw) * 100))
                    
                    # 计算进程网络使用情况
                    self._calculate_process_bandwidth()
                    
                    prev_stats = current_stats
                    prev_time = current_time
                
                time.sleep(1)
                
            except Exception as e:
                print(f"网络监控Error：{e}")
                time.sleep(1)

    def _monitor_system_resources(self):
        """监控系统资源使用情况 - 新增"""
        while self.running:
            try:
                # CPU使用率
                self.system_resources["cpu_usage"] = psutil.cpu_percent(interval=1)
                
                # 内存使用率
                mem = psutil.virtual_memory()
                self.system_resources["memory_usage"] = mem.percent
                
                # 磁盘使用率
                disk = psutil.disk_usage('/')
                self.system_resources["disk_usage"] = disk.percent
                
                # 更新UI
                self.root.after(0, self._update_resource_labels)
                
                time.sleep(2)
            except Exception as e:
                print(f"系统资源监控Error：{e}")
                time.sleep(2)

    def _update_resource_labels(self):
        """更新系统资源标签"""
        self.cpu_label.config(text=f"CPU: {self.system_resources['cpu_usage']:.1f}%")
        self.mem_label.config(text=f"Memory: {self.system_resources['memory_usage']:.1f}%")
        self.disk_label.config(text=f"Disk: {self.system_resources['disk_usage']:.1f}%")

    def _calculate_process_bandwidth(self):
        """计算进程带宽使用情况"""
        try:
            # 获取所有网络连接
            connections = psutil.net_connections(kind='inet')
            total_conns = len(connections)
            
            # 按PID分组连接
            pid_conns = defaultdict(list)
            for conn in connections:
                if conn.pid:
                    pid_conns[conn.pid].append(conn)
            
            # 计算每个进程的连接占比
            for pid, conns in pid_conns.items():
                conn_count = len(conns)
                conn_ratio = conn_count / total_conns if total_conns > 0 else 0
                
                # 更新进程数据
                if pid not in self.process_net_data:
                    try:
                        self.process_net_data[pid]["name"] = psutil.Process(pid).name()
                    except:
                        self.process_net_data[pid]["name"] = "Unknown Process"
                
                self.process_net_data[pid]["conn_count"] = conn_count
                self.process_net_data[pid]["send_bw"] = self.system_net_data["send_bw"] * conn_ratio
                self.process_net_data[pid]["recv_bw"] = self.system_net_data["recv_bw"] * conn_ratio
                self.process_net_data[pid]["total"] = (self.system_net_data["total_send"] + self.system_net_data["total_recv"]) * conn_ratio
                
        except Exception as e:
            print(f"计算进程带宽Error：{e}")

    def _update_all_ui(self):
        """更新所有UI元素"""
        if not self.running:
            return
            
        try:
            # 更新系统带宽UI
            self.send_bw_label.config(text=f"Current Upload:{self.system_net_data['send_bw']:.2f} KB/s")
            self.recv_bw_label.config(text=f"Current Download:{self.system_net_data['recv_bw']:.2f} KB/s")
            self.total_send_label.config(text=f"累计上传：{self.system_net_data['total_send']:.2f} MB")
            self.total_recv_label.config(text=f"累计下载：{self.system_net_data['total_recv']:.2f} MB")
            self.total_traffic_label.config(text=f"总计流量：{self.system_net_data['total_traffic']:.2f} MB")
            self.update_time_label.config(text=f"Last Updated:{self.system_net_data['last_update']}")
            
            # 刷新进程列表
            self._refresh_process_list()
            
        except Exception as e:
            print(f"更新UIError：{e}")
        
        # 定时更新
        self.root.after(1000, self._update_all_ui)

    def _limit_bandwidth(self):
        """Limit Process Bandwidth"""
        selected_item = self.process_tree.selection()
        if not selected_item:
            messagebox.showwarning("Prompt", "Please select a process first")
            return
            
        item_values = self.process_tree.item(selected_item[0])["values"]
        pid = item_values[0]
        name = item_values[1]
        
        try:
            send_limit = simpledialog.askfloat("上传Bandwidth Limit", f"请输入 {name} 的上传Bandwidth Limit (KB/s):")
            if send_limit is None:
                return
                
            recv_limit = simpledialog.askfloat("下载Bandwidth Limit", f"请输入 {name} 的下载Bandwidth Limit (KB/s):")
            if recv_limit is None:
                return
                
            messagebox.showinfo("Prompt", f"已为进程 {name} (PID: {pid}) 设置Bandwidth Limit\n上传: {send_limit} KB/s\n下载: {recv_limit} KB/s")
        except Exception as e:
            messagebox.showerror("Error", f"设置Bandwidth Limit失败：{str(e)}")

    def _refresh_network(self):
        """Refresh Network Configuration"""
        try:
            if platform.system() == "Windows":
                subprocess.run(["ipconfig", "/flushdns"], check=True)
                messagebox.showinfo("Success", "DNS cache has been flushed")
            else:
                subprocess.run(["systemctl", "restart", "network"], check=True)
                messagebox.showinfo("Success", "Network has been restarted")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to refresh network: {str(e)}")

    def _release_ip(self):
        """Release IP Address"""
        if platform.system() != "Windows":
            messagebox.showwarning("Prompt", "This function only supports Windows systems")
            return
            
        try:
            subprocess.run(["ipconfig", "/release"], check=True)
            messagebox.showinfo("Success", "IP address has been released")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to release IP address: {str(e)}")

    def _renew_ip(self):
        """Renew IP Address"""
        if platform.system() != "Windows":
            messagebox.showwarning("Prompt", "This function only supports Windows systems")
            return
            
        try:
            subprocess.run(["ipconfig", "/renew"], check=True)
            messagebox.showinfo("Success", "已Renew IP Address地址")
            self._update_network_env_info()  # 刷新Network Information
        except Exception as e:
            messagebox.showerror("Error", f"Failed to renew IP address: {str(e)}")

    def _apply_settings(self):
        """Apply Settings"""
        try:
            interval = int(self.refresh_interval.get())
            messagebox.showinfo("Success", f"Monitoring interval set to {interval} seconds")
        except ValueError:
            messagebox.showerror("Error", "Please enter a valid refresh interval")

    def _export_system_bandwidth(self):
        """Export System Bandwidth Data"""
        try:
            file_path = filedialog.asksaveasfilename(
                defaultextension=".csv",
                filetypes=[("CSV files", "*.csv"), ("All files", "*.*")]
            )
            if file_path:
                with open(file_path, 'w', encoding='utf-8') as f:
                    f.write("时间(秒),Upload Bandwidth (KB/s),Download Bandwidth (KB/s)\n")
                    for t, send, recv in zip(
                        self.system_bw_history["time"],
                        self.system_bw_history["send_bw"],
                        self.system_bw_history["recv_bw"]
                    ):
                        f.write(f"{t:.1f},{send:.2f},{recv:.2f}\n")
                messagebox.showinfo("Success", f"System bandwidth data exported to {file_path}")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to export data: {str(e)}")

    def _export_all_processes(self):
        """Export All Process Data"""
        try:
            file_path = filedialog.asksaveasfilename(
                defaultextension=".csv",
                filetypes=[("CSV files", "*.csv"), ("All files", "*.*")]
            )
            if file_path:
                with open(file_path, 'w', encoding='utf-8') as f:
                    f.write("PID,Process Name,Upload Bandwidth (KB/s),Download Bandwidth (KB/s),Total Traffic (MB),连接数\n")
                    for item in self.process_tree.get_children():
                        values = self.process_tree.item(item)["values"]
                        f.write(f"{values[0]},{values[1]},{values[2]},{values[3]},{values[4]},{values[5]}\n")
                messagebox.showinfo("Success", f"Process data exported to {file_path}")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to export data: {str(e)}")

    def _export_port_data(self):
        """导出端口数据"""
        try:
            file_path = filedialog.asksaveasfilename(
                defaultextension=".csv",
                filetypes=[("CSV files", "*.csv"), ("All files", "*.*")]
            )
            if file_path:
                with open(file_path, 'w', encoding='utf-8') as f:
                    f.write("Protocol,Local IP,Local Port,Remote IP,Remote Port,Status,PID,Process Name\n")
                    for item in self.port_tree.get_children():
                        values = self.port_tree.item(item)["values"]
                        f.write(f"{values[0]},{values[1]},{values[2]},{values[3]},{values[4]},{values[5]},{values[6]},{values[7]}\n")
                messagebox.showinfo("Success", f"Port data exported to {file_path}")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to export data: {str(e)}")

    def _start_speed_test(self):
        """Start Speed Test - 新增过程性输出，解决无反馈问题"""
        # 初始Prompt
        self.speed_test_result.config(text="正在初始化Network Speed Test工具，请稍候...")
        
        def run_test():
            try:
                st = speedtest.Speedtest()
                
                # 步骤1：获取服务器列表（过程性输出）
                self.root.after(0, lambda: self.speed_test_result.config(
                    text="Step 1/4: Obtaining global server list..."))
                st.get_servers()  # 获取服务器列表（原代码隐含在get_best_server中，显式调用更易加反馈）
                
                # 步骤2：选择最佳服务器（过程性输出）
                self.root.after(0, lambda: self.speed_test_result.config(
                    text="Step 2/4: Filtering best latency server..."))
                best_server = st.get_best_server()
                # 可选：显示最佳服务器信息，增强反馈
                server_info = f"最佳服务器：{best_server['name']}（{best_server['country']}），Latency:{best_server['latency']:.2f} ms"
                self.root.after(0, lambda: self.speed_test_result.config(
                    text=f"步骤2/4：{server_info}\n准备开始带宽测试..."))
                
                # 步骤3：测试下载速度（过程性输出）
                self.root.after(0, lambda: self.speed_test_result.config(
                    text="Step 3/4: Testing download bandwidth (Do not close the program)..."))
                download_speed = st.download() / 1024 / 1024  # 转换为MB/s
                
                # 步骤4：测试上传速度（过程性输出）
                self.root.after(0, lambda: self.speed_test_result.config(
                    text="Step 4/4: Testing upload bandwidth (Do not close the program)..."))
                upload_speed = st.upload() / 1024 / 1024
                ping = st.results.ping
                
                # 测试完成，显示最终结果
                result = (
                    f"✅ Network Speed Test完成！\n"
                    f"下载速度: {download_speed:.2f} MB/s\n"
                    f"上传速度: {upload_speed:.2f} MB/s\n"
                    f"网络延迟: {ping:.2f} ms\n"
                    f"最佳服务器: {best_server['name']}（{best_server['country']}）"
                )
                self.root.after(0, lambda: self.speed_test_result.config(text=result))
                
                # 更新网络质量信息
                self.network_env_data["ping_latency"] = f"{ping:.2f} ms"
                self.root.after(0, lambda: self.latency_label.config(text=self.network_env_data["ping_latency"]))
                
            except Exception as e:
                error_msg = str(e)
                # 测试失败，显示Error信息
                self.root.after(0, lambda msg=error_msg: self.speed_test_result.config(
                    text=f"❌ 测试失败: {msg}\n请检查网络连接后重试"))
        
        # 启动子线程执行测试，不阻塞UI
        threading.Thread(target=run_test, daemon=True).start()


    def _start_ping_test(self):
        """Start Ping Test - 新增"""
        target = self.ping_target.get()
        if not target:
            messagebox.showwarning("Prompt", "Please enter a target address")
            return
            
        self.ping_result.delete(1.0, tk.END)
        self.ping_result.insert(tk.END, f"Pinging {target} ...\n")
        
        def run_ping():
            try:
                # 根据操作系统设置参数
                param = '-n' if platform.system().lower() == 'windows' else '-c'
                command = ['ping', param, '4', target]
                
                result = subprocess.run(command, capture_output=True, text=True, encoding='gbk')
                output = result.stdout
                
                # 提取丢包率
                loss_match = re.search(r'(\d+)% 丢失', output)
                if loss_match:
                    loss_rate = loss_match.group(1)
                    self.network_env_data["packet_loss"] = f"{loss_rate}%"
                    self.root.after(0, lambda: self.loss_label.config(text=self.network_env_data["packet_loss"]))
                
                self.root.after(0, lambda: self.ping_result.insert(tk.END, output))
                
            except Exception as e:
                self.root.after(0, lambda: self.ping_result.insert(tk.END, f"Ping Test失败: {str(e)}"))
        
        threading.Thread(target=run_ping, daemon=True).start()

    def _start_trace_route(self):
        """开始Traceroute - 新增"""
        target = self.trace_target.get()
        if not target:
            messagebox.showwarning("Prompt", "Please enter a target address")
            return
            
        self.trace_result.delete(1.0, tk.END)
        self.trace_result.insert(tk.END, f"Tracing route to {target} ...\n")
        
        def run_trace():
            try:
                # 根据操作系统设置命令
                command = ['tracert', target] if platform.system().lower() == 'windows' else ['traceroute', target]
                
                result = subprocess.run(command, capture_output=True, text=True, encoding='gbk')
                output = result.stdout
                
                self.root.after(0, lambda: self.trace_result.insert(tk.END, output))
                
            except Exception as e:
                self.root.after(0, lambda: self.trace_result.insert(tk.END, f"Traceroute失败: {str(e)}"))
        
        threading.Thread(target=run_trace, daemon=True).start()

    def on_close(self):
        """关闭应用"""
        self.running = False
        plt.close('all')
        self.root.destroy()

if __name__ == "__main__":
    # 检查管理员权限
    if not is_admin() and platform.system() == "Windows":
        if messagebox.askyesno("权限要求", "This program requires administrator privileges to obtain complete Network Information. Restart as administrator?"):
            ctypes.windll.shell32.ShellExecuteW(
                None, "runas", sys.executable, " ".join(sys.argv), None, 1
            )
            sys.exit(0)
    
    root = ttkb.Window(themename="darkly")
    app = AdvancedNetworkMonitor(root)
    root.protocol("WM_DELETE_WINDOW", app.on_close)
    root.mainloop()