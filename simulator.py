"""800 x 480 desktop harness for the ARM probe executables."""
import tkinter as tk
import sys
from arm_model import execute,DEVICE,ROOT
from window_model import Window

INK="#101720"
PANEL="#192532"
TEXT="#f0f4f7"
MUTED="#a6bbce"
TEAL="#64e6c3"
AMBER="#ffcf87"
FONT="Microsoft YaHei UI"
MODES=[("正常","normal"),("U 盘只读","readonly"),("报告重名","existing"),("接口缺失","missing")]

class App:
    def __init__(self,root):
        self.root=root
        width,height=DEVICE["display"]
        root.title("CEProbe  ·  A4L  /  ARM 程序调试")
        root.geometry(f"{width}x{height}")
        root.resizable(False,False)
        root.configure(bg=INK)
        def label(text,x,y,size=14,fg=TEXT,bold=False):
            item=tk.Label(root,text=text,bg=INK,fg=fg,font=(FONT,-size,"bold" if bold else "normal"),anchor="w")
            item.place(x=x,y=y)
            return item
        def button(text,x,y,w,h,cmd):
            btn=tk.Button(root,text=text,command=cmd,bg=PANEL,fg=TEXT,activebackground=TEAL,
                activeforeground=INK,font=(FONT,-15,"bold"),bd=0,relief="flat",cursor="hand2",highlightthickness=0)
            btn.place(x=x,y=y,width=w,height=h)
            return btn
        label("CEProbe",22,12,24,TEAL,True)
        label("A4L   /   ARM 程序调试",156,20,15,MUTED)
        label(f"WinCE {DEVICE['os'][0]}.{DEVICE['os'][1]}    ·    {width} × {height}    ·    {DEVICE['ram']/2**20:.1f} MiB RAM",480,20,15)
        self.tabs=[]
        for i,(title,app) in enumerate([("原车报告",None),("HELLO","HELLO"),("PROBE","PROBE"),("SCAN","SCAN"),("TEST","TEST"),("AUDIO","AUDIO"),("旧版 0.7","VIDEO"),("画面 0.8","FRAME"),("网络 0.9","NET"),("USB 1.0","PHONE")]):
            self.tabs.append(button(title,10+78*i,66,75,47,lambda a=app:self.select(a)))
        self.canvas=tk.Canvas(root,bg=INK,bd=0,highlightthickness=0,cursor="hand2")
        self.canvas.bind("<ButtonPress-1>",lambda e:setattr(self,"down",(e.x,e.y)))
        self.canvas.bind("<ButtonRelease-1>",lambda e:self.touch((*self.down,e.x,e.y)))
        self.down=(0,0)
        root.bind("<Escape>",lambda e:self.select(None))
        self.caption=label("",22,132,15,TEAL,True)
        self.switch=button("",590,124,184,38,self.cycle)
        box=tk.Frame(root,bg=PANEL)
        box.place(x=24,y=173,width=750,height=250)
        scroll=tk.Scrollbar(box)
        scroll.pack(side="right",fill="y")
        self.body=tk.Text(box,wrap="word",font=("Consolas",-16),bg=PANEL,fg=TEXT,
              bd=0,padx=14,pady=9,spacing1=2,yscrollcommand=scroll.set,selectbackground="#296775")
        scroll.config(command=self.body.yview)
        self.body.pack(fill="both",expand=True)
        self.hint=label("",22,438,14,MUTED)
        self.mode=0
        self.hw=(ROOT/"reports/A4L/HW01.TXT").is_file()
        self.extended=self.hw
        self.select(None)
    def cycle(self):
        if self.app is None:
            self.extended=not self.extended
            self.select(None)
            return
        self.mode=(self.mode+1)%len(MODES)
        self.select(self.app)
    def touch(self,point=None):
        if point is not None: self.clicks.append(point)
        window=Window("normal",self.clicks)
        msg,out,_=execute(self.app,window=window)
        if msg:
            self.canvas.place_forget()
            self.root.title("CEProbe  ·  A4L  /  ARM 程序调试")
            self.caption.config(text=self.app+".EXE    /    模拟结果",fg=AMBER)
            self.body.config(state="normal")
            self.body.delete("1.0","end")
            self.body.insert("1.0",(msg+"\n\n"+out[0]).replace("\r\n","\n"))
            self.body.config(state="disabled")
            return
        self.canvas.delete("all")
        for kind,box,rgb,*args in window.ops:
            color=f"#{rgb&255:02x}{(rgb>>8)&255:02x}{rgb>>16:02x}"
            if kind=="rect": self.canvas.create_rectangle(*box,fill=color,outline="")
            else:
                text,sz=args
                l,t,r,b=box
                self.canvas.create_text((l+r)//2,(t+b)//2,text=text,fill=color,
                                        font=(FONT,-sz,"bold" if sz>20 else "normal"))
    def select(self,app):
        self.canvas.place_forget()
        self.root.title("CEProbe  ·  A4L  /  ARM 程序调试")
        self.app=app
        index=[None,"HELLO","PROBE","SCAN","TEST","AUDIO","VIDEO","FRAME","NET","PHONE"].index(app)
        for i,tab in enumerate(self.tabs):
            tab.config(bg=TEAL if i==index else PANEL,fg=INK if i==index else TEXT)
        title,scenario=MODES[self.mode]
        if app is None:
            self.switch.place_forget()
            if self.hw:
                self.switch.place(x=590,y=124,width=184,height=38)
                self.switch.config(text="查看基础报告" if self.extended else "查看设备报告")
            file=ROOT/"reports/A4L"/("HW01.TXT" if self.extended else "CE01.TXT")
            self.caption.config(text="实车记录    /    "+file.name,fg=TEAL)
            report=file.read_text(encoding="utf-16") if file.exists() else "未找到本机实车报告。可点击上方程序进行模拟。"
            self.hint.config(text="实测数据来自手套箱 USB 口。点击上方程序运行模拟，所有模拟写入均保留在内存中。")
        elif app in ("TEST","AUDIO"):
            self.switch.place_forget()
            self.hint.config(text="本次点击运行了 ARM 程序，耗时和音频为模拟值。再次点击对应标签可重试。")
            self.root.title("CEProbe  ·  鼠标模拟触摸    /    计时与音频为模拟值，无声音    /    Esc 返回")
            self.clicks=[]
            self.canvas.place(x=0,y=0,width=800,height=480)
            self.canvas.tk.call("raise",self.canvas._w)
            self.touch()
            return
        else:
            self.switch.place(x=590,y=124,width=184,height=38)
            self.switch.config(text="切换情景  ·  "+title)
            self.caption.config(text="模拟运行    /    "+app+".EXE",fg=AMBER)
            try:
                if self.hw and app=="SCAN" and scenario=="normal": scenario="replay"
                msg,outputs,attempts=execute(app,scenario)
                report=msg
                if outputs: report+="\n\n--- "+attempts[-1]+"  [SIMULATED] ---\n"+outputs[0]
            except Exception as error:
                report="模拟失败\n"+repr(error)
            self.hint.config(text="用 HW01.TXT 回放系统接口返回值，未连接车机。" if scenario=="replay" else "基础参数取自实车。其余接口使用模拟值，未连接真实设备。")
        if app=="PHONE":
            self.caption.config(text="CPUSB10.EXE  /  换盘流程模拟",fg=AMBER)
            self.hint.config(text="基于 HW01 的设备列表模拟拔盘和接手机，未访问真实 USB。实车结果请查看 US 报告。")
        if app=="NET":
            self.caption.config(text="VIDEO.EXE 0.9  /  网络查询模拟",fg=AMBER)
            self.hint.config(text="仅用模拟的无线接口和地址，不访问电脑网络。车机结果请查看实测 NT 报告。")
        if app=="FRAME":
            self.caption.config(text="VIDEO.EXE 0.8  /  ARM 解码测试",fg=AMBER)
            self.hint.config(text="实际运行 JPEG 和 RLE 解码。计时、触摸选项及显示均为模拟值，车机实测看 FR 报告。")
        if app=="VIDEO":
            self.caption.config(text="VIDEO.EXE  /  模拟日志（无实际解码）",fg=AMBER)
            self.hint.config(text="本页所有播放结果、听感和性能均来自模拟脚本。实车结果只看 U 盘中的 VD 文件。")
        self.body.config(state="normal")
        self.body.delete("1.0","end")
        self.body.insert("1.0",report.replace("\r\n","\n"))
        self.body.yview_moveto(0)
        self.body.config(state="disabled")

if __name__=="__main__":
    root=tk.Tk()
    if "--test" in sys.argv:
        root.withdraw()
        app=App(root)
        for program in ["HELLO","PROBE","SCAN"]:
            app.select(program)
            for _ in MODES:
                root.update_idletasks()
                text=app.body.get("1.0","end")
                assert ("HELLO OK" if program=="HELLO" else "OS 6.0") in text,text
                app.cycle()
        app.select("TEST")
        for tap in [(190,160),(630,142),(180,290),(400,400)]:
            app.touch(tap)
        assert "Heard: yes" in app.body.get("1.0","end")
        app.select("AUDIO")
        for tap in [(160,80),(120,195),(85,325),(600,178),(460,314),(400,410)]:
            app.touch(tap)
        assert "Heard: 左右分明" in app.body.get("1.0","end")
        app.select("VIDEO")
        assert "Simulated renderer" in app.body.get("1.0","end")
        app.select("FRAME")
        assert "FR01.TXT" in app.body.get("1.0","end") and "[Tile RLE" in app.body.get("1.0","end")
        app.select("NET")
        assert "NT01.TXT" in app.body.get("1.0","end") and "WZCEnumInterfaces status=0" in app.body.get("1.0","end")
        app.select("PHONE")
        assert "US01.TXT" in app.body.get("1.0","end") and "Samples=4" in app.body.get("1.0","end")
        app.select(None)
        root.destroy()
        print("UI smoke test passed")
    else:
        App(root)
        root.mainloop()
