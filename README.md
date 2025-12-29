# Process Network Monitoring and Analysis Tool
## English Version

### 1. Project Description
This is a professional desktop application developed based on Python, which integrates `tkinter` (with `ttkbootstrap` for UI beautification), `psutil`, and `matplotlib` libraries. It provides a one-stop solution for real-time monitoring and in-depth analysis of system process network usage, overall network bandwidth, port occupancy, and network environment. The application adopts a dark high-tech UI style, with complete functions and intuitive data visualization, which is suitable for technical personnel to perform system network troubleshooting and resource monitoring.

### 2. Key Features
- **Process Network Monitoring**: Real-time display of PID, process name, upload/download bandwidth, cumulative traffic, connection count and CPU usage of all processes; double-click to view detailed information.
- **System Total Bandwidth**: Visual monitoring of overall upload/download bandwidth of the system, with real-time gauge display and historical trend curve.
- **Network Environment Information**: Query public IP, ISP, ASN, default gateway, DNS server, network card details and network quality (latency, packet loss rate).
- **Port Occupancy Monitoring**: Filter and view TCP/UDP port occupancy, bind with corresponding process PID and name; double-click to view process details.
- **Network Diagnosis**: Integrated speed test (upload/download speed, latency), Ping test and traceroute function to quickly locate network problems.
- **Data Management**: Support export of system bandwidth, process network and port occupancy data in CSV format; support export of bandwidth trend charts in PNG format.
- **Process & Bandwidth Management**: Terminate processes, set bandwidth alerts, and configure upload/download bandwidth limits for specific processes.
- **System Resource Monitoring**: Real-time display of CPU, memory and disk usage status.

### 3. Interface Demonstration
- Main Application Interface
 ![text](screenshots/English/main_app.png)
- System Total Bandwidth Tab:
  ![text](screenshots/English/system_bandwidth_tab.png)
- Network Environment Information Tab:
  ![text](screenshots/English/network_env_tab.png)
- Port Occupancy Monitoring Tab:
    ![text](screenshots/English/port_monitor_tab.png)
- Operation Panel Tab:
    ![text](screenshots/English/operation_panel_tab.png)
- Network Diagnosis Tab:
    ![text](screenshots/English/network_diagnosis_tab.png)
- Process Detail Window - Basic Information Tab:
    ![text](screenshots/English/detail_basic_info.png)
- Process Detail Window - Network Information Tab:
  ![text](screenshots/English/detail_network_info.png)
- Process Detail Window - Bandwidth Curve Tab:
    ![text](screenshots/English/detail_bandwidth_chart.png)
- Process Detail Window - Connection Details Tab:
  ![text](screenshots/English/detail_connection_info.png)
- Process Detail Window - Traffic Analysis Tab:
    ![text](screenshots/English/detail_traffic_analysis.png)





### 4. Environment Requirements
- Python Version: 3.7 or higher (recommended 3.9+)
- Supported OS: Mainly Windows (partial functions compatible with Linux/macOS)
- Dependent Libraries:
  ```
  tkinter (built-in with Python)
  psutil
  ttkbootstrap
  matplotlib
  numpy
  requests
  netifaces
  speedtest-cli
  ctypes (built-in with Windows Python)
  platform (built-in)
  socket (built-in)
  ```

### 5. Installation Steps
1. Download or clone the project source code to the local machine
2. Open the command line terminal and navigate to the project directory
3. Install the required dependent libraries with the following command:
   ```bash
   pip install psutil ttkbootstrap matplotlib numpy requests netifaces speedtest-cli
   ```
4. (Optional) For Windows users, it is recommended to install Microsoft YaHei/SimHei font to ensure normal display of Chinese characters

### 6. Usage Instructions
1. **Run the Application**:
   - Execute the script directly: `python your_script_name.py`
   - The application will automatically detect administrator privileges (Windows only); it is recommended to run with administrator privileges to obtain complete network information
2. **Basic Operations**:
   - In the "Process Network Monitoring" tab, double-click any process to open the detailed information window
   - In each tab, click the "Refresh" button to manually update data
   - In the "Network Diagnosis" tab, enter the target address and click the corresponding button to perform speed test/Ping/traceroute
3. **Data Export**:
   - In the "Operation Panel" tab, click the corresponding export button to save data to the local disk (CSV format)
   - In the bandwidth curve tab (process detail window), click "Export Chart" to save the chart as a PNG file
4. **Bandwidth Management**:
   - In the process detail window, click "Set Bandwidth Alert" to configure upload/download bandwidth warning thresholds
   - In the "Process Network Monitoring" tab, select a process and click "Limit Process Bandwidth" to set bandwidth limits

### 7. Notes
- Administrator privileges are required to obtain complete process and network connection information (Windows system)
- Network diagnosis functions (speed test, Ping, traceroute) require a valid network connection
- The default UI uses the "darkly" theme of ttkbootstrap, which can be modified in the code if needed
- The historical data cache of the application is temporary and will be cleared after the application is closed
- For Linux/macOS users, some functions (such as IP release/renewal) are not supported

### 8. License
This project is licensed under the MIT License - see the LICENSE file for details.

---

## 中文版本
# 进程网络监控与分析工具

### 1. 项目概述
这是一款基于Python开发的专业桌面应用，集成`tkinter`（通过`ttkbootstrap`美化UI）、`psutil`和`matplotlib`库，提供系统进程网络使用情况、整体网络带宽、端口占用及网络环境的实时监控与深度分析一站式解决方案。应用采用暗色高科技UI风格，功能完备且数据可视化直观，适用于技术人员进行系统网络故障排查与资源监控。

### 2. 核心功能
- **进程网络监控**：实时显示所有进程的PID、进程名、上传/下载带宽、累计流量、连接数及CPU使用率；双击可查看进程详细信息。
- **系统总带宽监控**：可视化监控系统整体上传/下载带宽，配备实时仪表盘显示与历史趋势曲线图。
- **网络环境信息**：查询公网IP、运营商、ASN编号、默认网关、DNS服务器、网卡详情及网络质量（延迟、丢包率）。
- **端口占用监控**：筛选查看TCP/UDP端口占用情况，绑定对应进程PID与名称；双击可查看对应进程详情。
- **网络诊断工具**：集成网速测试（上传/下载速度、延迟）、Ping测试与路由追踪功能，快速定位网络问题。
- **数据管理功能**：支持将系统带宽、进程网络及端口占用数据导出为CSV格式；支持将带宽趋势图导出为PNG格式。
- **进程与带宽管理**：支持终止进程、设置带宽预警，可为指定进程配置上传/下载带宽限制。
- **系统资源监控**：实时显示CPU、内存与磁盘使用率状态。

### 3. 界面展示
- 主应用界面（6个标签页入口）：
 ![text](screenshots/Chinese/main_app.png)
- 系统总带宽标签页：
  ![text](screenshots/Chinese/system_bandwidth_tab.png)
- 网络环境信息标签页：
  ![text](screenshots/Chinese/network_env_tab.png)
- 端口占用监控标签页：
  ![text](screenshots/Chinese/port_monitor_tab.png)
- 操作面板标签页：
  ![text](screenshots/Chinese/operation_panel_tab.png)
- 网络诊断标签页：
  ![text](screenshots/Chinese/network_diagnosis_tab.png)
- 进程详细信息窗口-基本信息标签页：
  ![text](screenshots/Chinese/detail_basic_info.png)
- 进程详细信息窗口-网络信息标签页：
  ![text](screenshots/Chinese/detail_network_info.png)
- 进程详细信息窗口-带宽曲线图标签页：
  ![text](screenshots/Chinese/detail_bandwidth_chart.png)
- 进程详细信息窗口-连接详情标签页：
  ![text](screenshots/Chinese/detail_connection_info.png)
- 进程详细信息窗口-流量分析标签页：
  ![text](screenshots/Chinese/detail_traffic_analysis.png)

### 4. 环境要求
- Python版本：3.7及以上（推荐3.9+）
- 支持系统：主要支持Windows（部分功能兼容Linux/macOS）
- 依赖库：
  ```
  tkinter（Python内置）
  psutil
  ttkbootstrap
  matplotlib
  numpy
  requests
  netifaces
  speedtest-cli
  ctypes（Windows Python内置）
  platform（内置）
  socket（内置）
  ```

### 5. 安装步骤
1.  下载或克隆项目源代码至本地
2.  打开命令行终端，切换至项目目录
3.  使用以下命令安装所需依赖库：
   ```bash
   pip install psutil ttkbootstrap matplotlib numpy requests netifaces speedtest-cli
   ```
4.  （可选）Windows用户建议安装微软雅黑/黑体字体，确保中文正常显示

### 6. 使用方法
1.  **运行应用**：
    - 直接执行脚本：`python 你的脚本文件名.py`
    - 应用会自动检测管理员权限（仅Windows）；建议以管理员身份运行，以获取完整网络信息
2.  **基本操作**：
    - 在「进程网络监控」标签页中，双击任意进程可打开详细信息窗口
    - 各标签页中点击「刷新」按钮可手动更新数据
    - 在「网络诊断」标签页中，输入目标地址后点击对应按钮，可执行网速测试/Ping/路由追踪
3.  **数据导出**：
    - 在「操作面板」标签页中，点击对应导出按钮，可将数据保存至本地磁盘（CSV格式）
    - 在进程详情窗口的带宽曲线图标签页中，点击「导出图表」可将图表保存为PNG文件
4.  **带宽管理**：
    - 在进程详情窗口中，点击「设置带宽预警」可配置上传/下载带宽预警阈值
    - 在「进程网络监控」标签页中，选中进程后点击「限制进程带宽」可设置带宽限制

### 7. 注意事项
- 获取完整的进程与网络连接信息需要管理员权限（Windows系统）
- 网络诊断功能（网速测试、Ping、路由追踪）需要有效的网络连接
- 应用默认UI采用ttkbootstrap的「darkly」主题，可在代码中自行修改
- 应用的历史数据缓存为临时缓存，关闭应用后将被清空
- Linux/macOS用户部分功能（如IP释放/重新获取）不支持

### 8. 许可证
本项目采用MIT许可证开源 - 详情请查看LICENSE文件。