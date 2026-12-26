// The USB launcher never creates registry entries. It can recover an interrupted
// run even if the helper or DLL has already disappeared from \Temp.
static int install_image(const C *path,const unsigned char *data,U size) {
    if(matches(path,data,size)) return 1;
    U f=CreateFileW(path,0x40000000,0,0,1,0x80,0);
    if(f==BAD) return 0;
    U n=0,ok=WriteFile(f,data,size,&n,0) && n==size;
    if(!CloseHandle(f) || !ok) return 0;
    return matches(path,data,size);
}
static int clean_image(const C *path,const unsigned char *data,U size) {
    if(matches(path,data,size)) return !!remove12(path);
    U f=CreateFileW(path,0x80000000,1,0,3,0x80,0);
    if(f==BAD) return GetLastError()==2;
    CloseHandle(f);
    return 0;
}
#if defined(LINK17) || defined(MODE19)
#include "clean17.h"
#endif
static int prepare(void) {
    if(!reg12()) return fail(L"缺少所需的清理接口，未开始测试。请拍照。");
    int state=state12();
    if(state==FOREIGN12 || state==ERROR12)
        return fail(L"已有其他规则或无法检查注册表。未修改，请拍照。");
    if(state==OWN12) {
#ifdef NEXT685
        /* A normal 6.85 exit can leave the temporary client registered until
           the phone is detached; clean it silently on the next launch. */
        if(!withdraw12(0)) return fail(L"上次的临时驱动仍在使用。请断开手机后再运行本程序。");
#else
        if(MessageBoxW(0,L"发现上次测试的临时规则。\r\n请先断开手机。确定仅清理，取消则退出。",CAP,0x40001)!=1) return 0;
        if(!withdraw12(0)) return fail(L"未确认清理。请勿接手机，请拍照。");
#endif
    } else {
#ifdef NEXT685
        /* Normal launch is non-modal: the home screen already explains the
           test session.  Keep only the exceptional cleanup prompt above. */
        U answer=6;
        if(!find(L"InterlockedCompareExchange")) return fail(L"缺少同步接口，未启动。请拍照。");
#elif defined(NEXT684)
        U answer=MessageBoxW(0,L"请停车、退出播放器，USB 口先留空，保留测试 SD 卡。\r\n是：启动有线 CarPlay，按提示插线，使用临时驱动。\r\n否：仅清理临时程序。取消：退出。",CAP,0x40203);
        if(answer==6) {
            if(!find(L"InterlockedCompareExchange")) return fail(L"缺少同步接口，未启动。请拍照。");
            if(MessageBoxW(0,L"允许连接 iPhone 并在本张测试 SD 卡上记住配对吗？\r\n首次请在手机上点「信任」。配对记录含私钥，不进报告。请保管好卡，可在设置中忘记手机。\r\n投屏时可播放声音，右上角长按可退出。若卡住可能需要重启。",CAP,0x40104)!=6) return 0;
        }
#elif defined(NEXT617)
#if defined(NEXT619) && (!defined(NEXT620) || defined(NEXT621))
#if defined(SD639) || defined(SD640) || defined(SD641) || defined(SD642) || defined(SD643) || defined(SD644) || defined(SD645) || defined(SD646) || defined(SD647) || defined(SD648) || defined(SD649) || defined(SD650) || defined(SD651) || defined(SD652)
        U answer=MessageBoxW(0,L"停车并退出播放器。请保留 SD 卡，USB 口先留空。\r\n是：单轮网络测试，按提示接手机。\r\n将清理已核对的旧助手并使用临时驱动。否：仅清理。取消：退出。",CAP,0x40203);
#else
        U answer=MessageBoxW(0,L"停车并退出播放器，先不要拔盘。\r\n是：开始单轮 USB 地址核对，无需选择模式。\r\n会清理已核对的旧助手，并使用临时助手和驱动。\r\n否：仅清理。取消：退出。",CAP,0x40203);
#endif
#else
        U answer=MessageBoxW(0,L"停车并退出播放器，先不要拔盘。\r\n是：开始一次 USB 网络对照测试，稍后选 A 或 B。\r\n会清理已核对的旧助手，并使用临时助手和驱动。\r\n否：仅清理。取消：退出。",CAP,0x40203);
#endif
        if(answer==6) {
            if(!find(L"InterlockedCompareExchange")) return fail(L"缺少同步接口，未启动。请拍照。");
            if(MessageBoxW(0,L"允许临时配对和有线 CarPlay 启动测试吗？\r\n手机上点「信任此电脑」并输入锁屏密码。加密 QueryType 后连接一次 CarKit 服务，进行认证、识别和订阅。\r\n可用时最多发送 3 次启动请求并测试网络，不播放媒体。身份仅在内存使用。车机若卡住可能需要重启。\r\n选否退出。",CAP,0x40104)!=6) return 0;
        }
#elif defined(NEXT60)
        U answer=MessageBoxW(0,L"停车，退出播放器，先不要拔盘。\r\n选是按已知初始和切换后状态尝试一次切换、配对、iAP2 控制会话 v1 的 MFi 认证和认证后识别，选否仅清理。\r\n将清理已核对的旧助手，拔盘前读取 mfi-identity 认证身份，拔盘后预生成临时 RSA-2048 密钥（约 20 秒）。",CAP,0x40203);
        if(answer==6) {
            if(!find(L"InterlockedCompareExchange")) return fail(L"缺少同步接口，未启动。请拍照。");
            if(MessageBoxW(0,L"允许在您点击手机「信任此电脑」并输入锁屏密码后完成标准配对吗？\r\n加密 QueryType 后请求并连接一次 CarKit 服务，验证加密握手。\r\n控制会话 v1 下先完成 AA00/AA02 认证，再处理认证后的 StartIdentification 或主动发送设备识别信息，等待识别接受/回绝。\r\n身份在拔盘前从 U 盘读取并仅保留在内存，结束时清零。\r\n本版不发送电源订阅或 CarPlay 启动请求，不保存手机标识。\r\n手机可能重连，车机可能卡住或需重启。选否退出。",CAP,0x40104)!=6) return 0;
        }
#elif defined(V1AUTH59)
        U answer=MessageBoxW(0,L"停车，退出播放器，先不要拔盘。\r\n选是按已知初始和切换后状态尝试一次切换、配对和 iAP2 控制会话 v1 的 MFi 认证，选否仅清理。\r\n将清理已核对的旧助手，拔盘前读取 mfi-identity 认证身份，拔盘后预生成临时 RSA-2048 密钥（约 20 秒）。",CAP,0x40203);
        if(answer==6) {
            if(!find(L"InterlockedCompareExchange")) return fail(L"缺少同步接口，未启动。请拍照。");
            if(MessageBoxW(0,L"允许在您点击手机「信任此电脑」并输入锁屏密码后完成标准配对吗？\r\n加密 QueryType 后请求并连接一次 CarKit 服务，验证加密握手。\r\n控制会话 v1 下按 DiPlay 本地 mfi-identity 方式响应 AA00/AA02：发送证书和对 32 字节挑战的 ECDSA 签名，并等待 AA05/AA04。\r\n身份在拔盘前从 U 盘读取并仅保留在内存，结束时清零。\r\n本版不发送设备识别、不请求投屏，不保存手机标识。\r\n手机可能重连，车机可能卡住或需重启。选否退出。",CAP,0x40104)!=6) return 0;
        }
#elif defined(V158)
        U answer=MessageBoxW(0,L"停车，退出播放器，先不要拔盘。\r\n选是按已知初始和切换后状态尝试一次切换、配对和 iAP2 控制会话 v1 测试，选否仅清理。\r\n将清理已核对的旧助手，拔盘后预生成临时 RSA-2048 密钥（约 20 秒）。",CAP,0x40203);
        if(answer==6) {
            if(!find(L"InterlockedCompareExchange")) return fail(L"缺少同步接口，未启动。请拍照。");
            if(MessageBoxW(0,L"允许在您点击手机「信任此电脑」并输入锁屏密码后完成标准配对吗？\r\n加密 QueryType 后请求并连接一次 CarKit 服务。验证加密握手。\r\n只提议控制会话 v1，观察首条消息。\r\n不发设备说明，不请求投屏。\r\n不读取配件身份，不回复认证，不保存密钥或手机标识。\r\n手机可能重连，车机可能卡住或需重启。选否退出。",CAP,0x40104)!=6) return 0;
        }
#elif defined(POWER57)
        U answer=MessageBoxW(0,L"停车，退出播放器，先不要拔盘。\r\n选是按已知初始和切换后状态尝试一次切换、配对和 iAP2 识别，选否仅清理。\r\n将清理已核对的旧助手，拔盘后预生成临时 RSA-2048 密钥（约 20 秒）。",CAP,0x40203);
        if(answer==6) {
            if(!find(L"InterlockedCompareExchange")) return fail(L"缺少同步接口，未启动。请拍照。");
            if(MessageBoxW(0,L"允许在您点击手机「信任此电脑」并输入锁屏密码后完成标准配对吗？\r\n加密 QueryType 后请求并连接一次 CarKit 服务。验证加密握手。\r\n应请求发一次设备说明。电量订阅仅在本机自检。\r\n拒绝后取消识别，手机可能提示配件不受支持。\r\n不读取配件身份，不回复认证，不保存密钥或手机标识。\r\n手机可能重连，车机可能卡住或需重启。选否退出。",CAP,0x40104)!=6) return 0;
        }
#elif defined(CAPS56)
        U answer=MessageBoxW(0,L"停车，退出播放器，先不要拔盘。\r\n选是按已知初始和切换后状态尝试一次切换、配对和 iAP2 识别，选否仅清理。\r\n将清理已核对的旧助手，拔盘后预生成临时 RSA-2048 密钥（约 20 秒）。",CAP,0x40203);
        if(answer==6) {
            if(!find(L"InterlockedCompareExchange")) return fail(L"缺少同步接口，未启动。请拍照。");
            if(MessageBoxW(0,L"允许在您点击手机「信任此电脑」并输入锁屏密码后完成标准配对吗？\r\n加密 QueryType 后请求并连接一次 CarKit 服务。验证加密握手。\r\n仅应识别请求发一次 CEProbe 开发信息与固定测试标签。\r\n拒绝后取消识别，手机可能提示配件不受支持。\r\n不读取配件身份，不回复认证，不保存密钥或手机标识。\r\n手机可能重连，车机可能卡住或需重启。选否退出。",CAP,0x40104)!=6) return 0;
        }
#elif defined(MFI55)
        U answer=MessageBoxW(0,L"停车，退出播放器，先不要拔盘。\r\n选是按已知初始和切换后状态尝试一次切换、配对、iAP2 识别和 MFi 认证，选否仅清理。\r\n将清理已核对的旧助手，拔盘后读取 mfi-identity 认证身份并预生成临时 RSA-2048 密钥（约 20 秒）。",CAP,0x40203);
        if(answer==6) {
            if(!find(L"InterlockedCompareExchange")) return fail(L"缺少同步接口，未启动。请拍照。");
            if(MessageBoxW(0,L"允许在您点击手机「信任此电脑」并输入锁屏密码后完成标准配对吗？\r\n加密 QueryType 后请求并连接一次 CarKit 服务，验证加密握手。\r\n将按 DiPlay 的本地离线 P-256 方式响应手机认证：读取 U 盘 CEProbe\\mfi-identity 下的 identity.pk8 与 certificate.p7b，仅在内存中签名手机挑战。\r\n手机识别接受后，仅在收到 AA00/AA02 时发送证书或签名，并等待 AA05；不生成、不落盘凭据，不上传认证资料。\r\n声明可接收 CarPlay 通知和认证请求，不调整充电。不保存密钥或手机标识。\r\n手机可能重连，车机可能卡住或需重启。选否退出。",CAP,0x40104)!=6) return 0;
        }
#elif defined(POST54)
        U answer=MessageBoxW(0,L"停车，退出播放器，先不要拔盘。\r\n选是按已知初始和切换后状态尝试一次切换、配对和 iAP2 识别，选否仅清理。\r\n将清理已核对的旧助手，拔盘后预生成临时 RSA-2048 密钥（约 20 秒）。",CAP,0x40203);
        if(answer==6) {
            if(!find(L"InterlockedCompareExchange")) return fail(L"缺少同步接口，未启动。请拍照。");
            if(MessageBoxW(0,L"允许在您点击手机「信任此电脑」并输入锁屏密码后完成标准配对吗？\r\n加密 QueryType 后请求并连接一次 CarKit 服务。验证加密握手。\r\n仅应识别请求发一次 CEProbe 开发信息与固定测试标签。\r\n声明可接收 CarPlay 通知和认证请求，不回复认证。\r\n声明不向手机取电，不调整充电。不保存密钥或手机标识。\r\n手机可能重连，车机可能卡住或需重启。选否退出。",CAP,0x40104)!=6) return 0;
        }
#elif defined(INIT53)
        U answer=MessageBoxW(0,L"停车，退出播放器，先不要拔盘。\r\n选是按两种已知初始状态之一尝试一次切换、配对和 iAP2 识别，选否仅清理。\r\n将清理已核对的旧助手，拔盘后预生成临时 RSA-2048 密钥（约 20 秒）。",CAP,0x40203);
        if(answer==6) {
            if(!find(L"InterlockedCompareExchange")) return fail(L"缺少同步接口，未启动。请拍照。");
            if(MessageBoxW(0,L"允许在您点击手机「信任此电脑」并输入锁屏密码后完成标准配对吗？\r\n加密 QueryType 后请求并连接一次 CarKit 服务。验证加密握手。\r\n仅应识别请求发一次 CEProbe 开发信息与固定测试标签。\r\n声明可接收 CarPlay 通知和认证请求，不回复认证。\r\n声明不向手机取电，不调整充电。不保存密钥或手机标识。\r\n手机可能重连，车机可能卡住或需重启。选否退出。",CAP,0x40104)!=6) return 0;
        }
#elif defined(DESC52)
        U answer=MessageBoxW(0,L"停车，退出播放器，先不要拔盘。\r\n选是进入配置 5 标准配对与 iAP2 设备识别，选否仅清理。\r\n将清理已核对的旧助手，拔盘后预生成临时 RSA-2048 密钥（约 20 秒）。",CAP,0x40203);
        if(answer==6) {
            if(!find(L"InterlockedCompareExchange")) return fail(L"缺少同步接口，未启动。请拍照。");
            if(MessageBoxW(0,L"允许在您点击手机「信任此电脑」并输入锁屏密码后完成标准配对吗？\r\n加密 QueryType 后请求并连接一次 CarKit 服务。验证加密握手。\r\n仅应识别请求发一次 CEProbe 开发信息与固定测试标签。\r\n声明可接收 CarPlay 通知和认证请求，不回复认证。\r\n声明不向手机取电，不调整充电。不保存密钥或手机标识。\r\n手机可能重连，车机可能卡住或需重启。选否退出。",CAP,0x40104)!=6) return 0;
        }
#elif defined(IDENT51)
        U answer=MessageBoxW(0,L"停车，退出播放器，先不要拔盘。\r\n选是进入配置 5 标准配对与 iAP2 设备识别，选否仅清理。\r\n将清理已核对的旧助手，拔盘后预生成临时 RSA-2048 密钥（约 20 秒）。",CAP,0x40203);
        if(answer==6) {
            if(!find(L"InterlockedCompareExchange")) return fail(L"缺少同步接口，未启动。请拍照。");
            if(MessageBoxW(0,L"允许在您点击手机「信任此电脑」并输入锁屏密码后完成标准配对吗？\r\n加密 QueryType 后请求并连接一次 CarKit 服务。验证加密握手。\r\n仅应识别请求发一次 CEProbe 开发信息与固定测试标签。\r\n声明可接收 CarPlay 通知和认证请求，不回复认证。\r\n不保存密钥、证书或手机标识。\r\n手机可能重连，车机可能卡住或需重启。选否退出。",CAP,0x40104)!=6) return 0;
        }
#elif defined(CSM50)
        U answer=MessageBoxW(0,L"停车，退出播放器，先不要拔盘。\r\n选是进入配置 5 标准配对与 iAP2 控制接收，选否仅清理。\r\n将清理已核对的旧助手，拔盘后预生成临时 RSA-2048 密钥（约 20 秒）。",CAP,0x40203);
        if(answer==6) {
            if(!find(L"InterlockedCompareExchange")) return fail(L"缺少同步接口，未启动。请拍照。");
            if(MessageBoxW(0,L"允许在您点击手机「信任此电脑」并输入锁屏密码后完成标准配对吗？\r\n加密 QueryType 后请求并连接一次 CarKit 服务。验证加密握手。\r\n同步后接收首条控制消息，必要时补一次链路确认。\r\n不发送控制、身份或认证消息，不保存消息正文。\r\n不保存密钥、证书或手机标识。\r\n手机可能重连，车机可能卡住或需重启。选否退出。",CAP,0x40104)!=6) return 0;
        }
#elif defined(ISYN49)
        U answer=MessageBoxW(0,L"停车，退出播放器，先不要拔盘。\r\n选是进入配置 5 标准配对与 iAP2 同步，选否仅清理。\r\n将清理已核对的旧助手，拔盘后预生成临时 RSA-2048 密钥（约 20 秒）。",CAP,0x40203);
        if(answer==6) {
            if(!find(L"InterlockedCompareExchange")) return fail(L"缺少同步接口，未启动。请拍照。");
            if(MessageBoxW(0,L"允许在您点击手机「信任此电脑」并输入锁屏密码后完成标准配对吗？\r\n加密 QueryType 后请求并连接一次 CarKit 服务。验证加密握手。\r\n发送一次 iAP2 链路同步，校验后确认。不发身份或认证消息。\r\n不保存密钥、证书或手机标识。\r\n手机可能重连，车机可能卡住或需重启。选否退出。",CAP,0x40104)!=6) return 0;
        }
#elif defined(KTLS48)
        U answer=MessageBoxW(0,L"停车，退出播放器，先不要拔盘。\r\n选是进入配置 5 标准配对与 CarKit TLS，选否仅清理。\r\n将清理已核对的旧助手，拔盘后预生成临时 RSA-2048 密钥（约 20 秒）。",CAP,0x40203);
        if(answer==6) {
            if(!find(L"InterlockedCompareExchange")) return fail(L"缺少同步接口，未启动。请拍照。");
            if(MessageBoxW(0,L"允许在您点击手机「信任此电脑」并输入锁屏密码后完成标准配对吗？\r\n加密 QueryType 后请求并连接一次 CarKit 服务。只验证握手，不发应用数据。\r\n结束会话后只收网络数据。不保存密钥、证书或手机标识。\r\n手机可能重连，车机可能卡住或需重启。选否退出。",CAP,0x40104)!=6) return 0;
        }
#elif defined(KIT47)
        U answer=MessageBoxW(0,L"停车，退出播放器，先不要拔盘。\r\n选是进入配置 5 标准配对与 CarKit 检查，选否仅清理。\r\n将清理已核对的旧助手，拔盘后预生成临时 RSA-2048 密钥（约 20 秒）。",CAP,0x40203);
        if(answer==6) {
            if(!find(L"InterlockedCompareExchange")) return fail(L"缺少同步接口，未启动。请拍照。");
            if(MessageBoxW(0,L"允许在您点击手机「信任此电脑」并输入锁屏密码后完成标准配对吗？\r\n加密 QueryType 后请求启动一次 CarKit 服务，不连接该端口。\r\n结束会话后只收网络数据。不保存密钥、证书或手机标识。\r\n手机可能重连，车机可能卡住或需重启。选否退出。",CAP,0x40104)!=6) return 0;
        }
#elif defined(PAIR46)
        U answer=MessageBoxW(0,L"停车，退出播放器，先不要拔盘。\r\n选是进入配置 5 标准配对与 TLS 1.2 验证，选否仅清理。\r\n将清理已核对的旧助手，拔盘后预生成临时 RSA-2048 密钥（约 20 秒）。",CAP,0x40203);
        if(answer==6) {
            if(!find(L"InterlockedCompareExchange")) return fail(L"缺少同步接口，未启动。请拍照。");
            if(MessageBoxW(0,L"允许在您点击手机「信任此电脑」并输入锁屏密码后完成标准配对吗？\r\n随后仅通过 BearSSL TLS 1.2 发一次 QueryType 并发送 StopSession。\r\n不落盘保存任何私钥、证书或设备标识，退出前清零内存。\r\n手机可能重连，车机可能卡住或需重启。选否退出。",CAP,0x40104)!=6) return 0;
        }
#elif defined(PUBLIC40)
        U answer=MessageBoxW(0,L"停车，退出播放器，先不要拔盘。\r\n选是进入配置 5 测试确认，选否仅清理。\r\n清理已核对的旧助手，临时偏好配置 3 再改 5。",CAP,0x40203);
        if(answer==6) {
            if(!find(L"InterlockedCompareExchange")) return fail(L"缺少同步接口，未启动。请拍照。");
            if(MessageBoxW(0,L"允许请求一次 USB 模式 4 并临时启用数据接口吗？\r\n读取一次设备公钥，只检查格式和位数。\r\n不保存公钥，不配对，不发网络包。请勿点信任。\r\n手机可能重连，车机可能卡住或需重启。选否退出。",CAP,0x40104)!=6) return 0;
        }
#elif defined(FLOW44)
        U answer=MessageBoxW(0,L"停车，退出播放器，先不要拔盘。\r\n选是进入配置 5 测试确认，选否仅清理。\r\n清理已核对的旧助手，临时偏好配置 3 再改 5。",CAP,0x40203);
        if(answer==6) {
            if(!find(L"InterlockedCompareExchange")) return fail(L"缺少同步接口，未启动。请拍照。");
            if(MessageBoxW(0,L"允许请求一次 USB 模式 4 并临时启用数据接口吗？\r\n同一连接只读查询两次服务类型，第二次分段。\r\n仅发 QueryType，不配对，不发网络包。\r\n手机可能重连，车机可能卡住或需重启。选否退出。",CAP,0x40104)!=6) return 0;
        }
#elif defined(CONTROL39)
        U answer=MessageBoxW(0,L"停车，退出播放器，先不要拔盘。\r\n选是进入配置 5 测试确认，选否仅清理。\r\n清理已核对的旧助手，临时偏好配置 3 再改 5。",CAP,0x40203);
        if(answer==6) {
            if(!find(L"InterlockedCompareExchange")) return fail(L"缺少同步接口，未启动。请拍照。");
            if(MessageBoxW(0,L"允许请求一次 USB 模式 4 并临时启用数据接口吗？\r\n打开接口 3，使用 USBMUX 查询一次服务类型。\r\n仅发 QueryType，不配对，不发网络包。\r\n手机可能重连，车机可能卡住或需重启。选否退出。",CAP,0x40104)!=6) return 0;
        }
#elif defined(COEX29)
        U answer=MessageBoxW(0,L"停车，退出播放器，先不要拔盘。\r\n选是进入配置 5 测试确认，选否仅清理。\r\n清理已核对的旧助手，临时偏好配置 3 再改 5。",CAP,0x40203);
        if(answer==6) {
            if(!find(L"InterlockedCompareExchange")) return fail(L"缺少同步接口，未启动。请拍照。");
            if(MessageBoxW(0,L"允许请求一次 USB 模式 4 并临时启用数据接口吗？\r\n保持网络管道打开，发一次 USBMUX 版本查询。\r\n不配对，不发网络包，不保存内容。\r\n手机可能重连，车机可能卡住或需重启。选否退出。",CAP,0x40104)!=6) return 0;
        }
#elif defined(COMBO28)
        U answer=MessageBoxW(0,L"停车，退出播放器，先不要拔盘。\r\n选是进入配置 5 测试确认，选否仅清理。\r\n清理已核对的旧助手，临时偏好配置 3 再改 5。",CAP,0x40203);
        if(answer==6) {
            if(!find(L"InterlockedCompareExchange")) return fail(L"缺少同步接口，未启动。请拍照。");
            if(MessageBoxW(0,L"允许请求一次 USB 模式 4 并临时启用数据接口吗？\r\n先接收网络数据，再发一次 USBMUX 版本查询。\r\n不配对，不发网络包，不保存内容。\r\n手机可能重连，车机可能卡住或需重启。选否退出。",CAP,0x40104)!=6) return 0;
        }
#elif defined(RETRY38)
        U answer=MessageBoxW(0,L"停车，退出播放器，先不要拔盘。\r\n选是进入 USB 服务查询确认，选否仅清理。\r\n将清理已核对的旧助手，临时偏好配置 3 再改 5。\r\n手机可能重连，车机可能卡住或需重启。",CAP,0x40203);
        if(answer==6) {
            if(!find(L"InterlockedCompareExchange")) return fail(L"缺少同步接口，未启动。请拍照。");
            if(MessageBoxW(0,L"允许请求一次 USB 模式 4 并临时启用数据接口吗？\r\n只在手机 USB 链路发最多三条 IPv6 邻居请求（含一次重试），\r\n先查 remoted，收到对应记录后再查 CarPlay 控制。\r\n不配对，不保存地址和内容。选否退出。",CAP,0x40104)!=6) return 0;
        }
#elif defined(ORDER34)
        U answer=MessageBoxW(0,L"停车，退出播放器，先不要拔盘。\r\n选是进入 USB 服务查询确认，选否仅清理。\r\n将清理已核对的旧助手，临时偏好配置 3 再改 5。\r\n手机可能重连，车机可能卡住或需重启。",CAP,0x40203);
        if(answer==6) {
            if(!find(L"InterlockedCompareExchange")) return fail(L"缺少同步接口，未启动。请拍照。");
            if(MessageBoxW(0,L"允许请求一次 USB 模式 4 并临时启用数据接口吗？\r\n只在手机 USB 链路发最多两条 IPv6 邻居请求，\r\n先查 remoted，收到对应记录后再查 CarPlay 控制。\r\n不配对，不保存地址和内容。选否退出。",CAP,0x40104)!=6) return 0;
        }
#elif defined(SPLIT33)
        U answer=MessageBoxW(0,L"停车，退出播放器，先不要拔盘。\r\n选是进入 USB 服务查询确认，选否仅清理。\r\n将清理已核对的旧助手，临时偏好配置 3 再改 5。\r\n手机可能重连，车机可能卡住或需重启。",CAP,0x40203);
        if(answer==6) {
            if(!find(L"InterlockedCompareExchange")) return fail(L"缺少同步接口，未启动。请拍照。");
            if(MessageBoxW(0,L"允许请求一次 USB 模式 4 并临时启用数据接口吗？\r\n只在手机 USB 链路发最多两条 IPv6 邻居请求，\r\n验证后分别查询 CarPlay 控制和 remoted，最多两次。\r\n不配对，不保存地址和内容。选否退出。",CAP,0x40104)!=6) return 0;
        }
#elif defined(ASK30)
        U answer=MessageBoxW(0,L"停车，退出播放器，先不要拔盘。\r\n选是进入 USB 服务查询确认，选否仅清理。\r\n将清理已核对的旧助手，临时偏好配置 3 再改 5。\r\n手机可能重连，车机可能卡住或需重启。",CAP,0x40203);
        if(answer==6) {
            if(!find(L"InterlockedCompareExchange")) return fail(L"缺少同步接口，未启动。请拍照。");
            if(MessageBoxW(0,L"允许请求一次 USB 模式 4 并临时启用数据接口吗？\r\n只在手机 USB 链路发最多两条 IPv6 邻居请求，\r\n验证成功后再发一次 mDNS 服务查询。\r\n不配对，不保存地址和内容。选否退出。",CAP,0x40104)!=6) return 0;
        }
#elif defined(ND25)
        U answer=MessageBoxW(0,L"停车，退出播放器，先不要拔盘。\r\n选是进入 USB 双向测试确认，选否仅清理。\r\n将清理已核对的旧助手，临时偏好配置 3 再改 5。\r\n手机可能重连，车机可能卡住或需重启。",CAP,0x40203);
        if(answer==6) {
            if(!find(L"InterlockedCompareExchange")) return fail(L"缺少同步接口，未启动。请拍照。");
            if(MessageBoxW(0,L"允许请求一次 USB 模式 4 并临时启用数据接口吗？\r\n只在手机 USB 链路发最多两条 IPv6 邻居请求，\r\n检查临时地址冲突，再验证手机能否回应。\r\n不配对，不保存地址和内容。选否退出。",CAP,0x40104)!=6) return 0;
        }
#elif defined(NET634)
        U answer=MessageBoxW(0,L"停车并退出播放器，暂时不要拔盘。\r\n是：进入接口 5 网络接收确认。\r\n否：仅清理。取消：退出。",CAP,0x40203);
        if(answer==6) {
            if(!find(L"InterlockedCompareExchange")) return fail(L"缺少同步接口，未启动。请拍照。");
            if(MessageBoxW(0,L"允许请求一次 USB 模式 4 并临时启用接口 5 吗？\r\n观察约 30 秒，收发 IPv6，监听 TCP 7000，不配对，不启动 CarPlay。\r\n仅记录统计，不保存网络内容。\r\n手机可能自动重连。选否退出。",CAP,0x40104)!=6) return 0;
        }
#elif defined(PASSIVE630)
        U answer=MessageBoxW(0,L"停车并退出播放器，暂时不要拔盘。\r\n是：进入接口 5 被动观察确认。\r\n否：仅清理。取消：退出。",CAP,0x40203);
        if(answer==6) {
            if(!find(L"InterlockedCompareExchange")) return fail(L"缺少同步接口，未启动。请拍照。");
            if(MessageBoxW(0,L"允许请求一次 USB 模式 4 并临时启用接口 5 吗？\r\n观察约 30 秒，只接收，不配对，不启动 CarPlay。\r\n仅记计数、时长、首个 SYN 目的端口及地址类别。\r\n手机可能自动重连。选否退出。",CAP,0x40104)!=6) return 0;
        }
#elif defined(TRAFFIC24)
        U answer=MessageBoxW(0,L"停车，退出播放器，先不要拔盘。\r\n选是进入 IPv6 接收测试确认。\r\n选否仅清理，取消退出。",CAP,0x40203);
        if(answer==6) {
            if(!find(L"InterlockedCompareExchange")) return fail(L"缺少同步接口，未启动。请拍照。");
            if(MessageBoxW(0,L"请求一次 USB 模式 4 并临时启用两个数据接口吗？\r\n清理已核对的旧助手，临时偏好配置 3 再改 5。\r\n只接收并统计，不保存地址或内容，不配对。\r\n手机可能重连，车机可能卡住或需重启。选否退出。",CAP,0x40104)!=6) return 0;
        }
#elif defined(RX22)
        U answer=MessageBoxW(0,L"停车，退出播放器，先不要拔盘。\r\n选是进入 NCM 接收测试确认。\r\n选否仅清理，取消退出。",CAP,0x40203);
        if(answer==6) {
            if(!find(L"InterlockedCompareExchange")) return fail(L"缺少同步接口，未启动。请拍照。");
            if(MessageBoxW(0,L"请求一次 USB 模式 4 并临时启用两个数据接口吗？\r\n清理已核对的旧助手，临时偏好配置 3 再改 5。\r\n只接收，不发网络包，不保存内容，不配对。\r\n手机可能重连，车机可能卡住或需重启。选否退出。",CAP,0x40104)!=6) return 0;
        }
#elif defined(NTB21)
        U answer=MessageBoxW(0,L"停车，退出播放器，先不要拔盘。\r\n是：进入 NCM 参数测试确认。\r\n否：仅清理。取消：退出。",CAP,0x40203);
        if(answer==6) {
            if(!find(L"InterlockedCompareExchange")) return fail(L"缺少同步接口，未启动。请拍照。");
            if(MessageBoxW(0,L"是否向手机请求一次 USB 模式 4，再读 NCM 参数？\r\n将清理已核对的旧助手，临时偏好配置 3 再改 5。\r\n手机可能断开重连，车机可能卡住或需重启。\r\n不配对、不发网络包、不强制重置。选否退出。",CAP,0x40104)!=6) return 0;
        }
#elif defined(SWITCH20)
        U answer=MessageBoxW(0,L"停车并退出播放器，先不要拔盘。\r\n是：进入手机 USB 模式切换测试确认。\r\n否：仅清理。取消：退出。",CAP,0x40203);
        if(answer==6) {
            if(!find(L"InterlockedCompareExchange")) return fail(L"缺少同步接口，未启动。请拍照。");
            if(MessageBoxW(0,L"是否允许本次向 iPhone 请求一次 USB 模式 4？\r\n手机可能断开重连，车机可能卡住或需重启。\r\n将清理已核对的旧助手，临时匹配手机。\r\n不配对、不刷机、不强制重置 USB。\r\n选否退出。",CAP,0x40104)!=6) return 0;
        }
#elif defined(MODE19)
        U answer=MessageBoxW(0,L"停车，退出播放器，先不要拔盘。\r\n是：清理已核对的旧助手，临时匹配手机，\r\n只读 USB 配置和模式，不切换、不配对。\r\n可能卡死或残留。否：仅清理。取消：退出。",CAP,0x40203);
#elif defined(TYPE18)
        U answer=MessageBoxW(0,L"停车，退出播放器，先不要拔盘。\r\n是：清理已核对的旧助手，临时连接手机，\r\n仅查服务类型，不配对。可能卡死或残留。\r\n否：只清理本版和旧助手。取消：退出。",CAP,0x40203);
#elif defined(LINK17)
        U answer=MessageBoxW(0,L"停车并退出播放器，先不要拔盘。\r\n是：临时匹配 05AC:12A8，偏好配置 3。\r\n仅连接一次控制端口后关闭，不配对。\r\n可能卡死或残留。否：清理本版及已核对的旧助手。\r\n取消：退出。",CAP,0x40203);
#elif defined(HELLO16)
        U answer=MessageBoxW(0,L"停车并退出播放器，先不要拔盘。\r\n是：临时匹配 05AC:12A8，偏好配置 3。\r\n只收发一次 USBMUX 版本，不配对。\r\n可能卡死或残留。否：仅清理。取消：退出。",CAP,0x40203);
#elif defined(ROUTE15)
        U answer=MessageBoxW(0,L"停车并退出播放器，先不要拔盘。\r\n是：临时匹配 05AC:12A8，偏好配置 3。\r\n可能改变本次 USB 功能、卡死或残留。\r\n否：仅清理本版文件。取消：退出。",CAP,0x40203);
#elif defined(MATCH14)
        U answer=MessageBoxW(0,L"停车并退出播放器，先不要拔盘。\r\n是：临时注册 05AC:12A8 的网络接口，\r\n超时后可选照片接口对照，不读取照片。\r\n可能卡死或残留。否：仅清理。取消：退出。",CAP,0x40203);
#else
        U answer=MessageBoxW(0,L"停车并退出播放器，先不要拔盘。\r\n是：临时助手和 DLL，仅匹配 05AC:12A8。\r\n系统加载有卡死和残留风险，可能需重启。\r\n否：仅清理本版临时文件。取消：退出。",CAP,0x40203);
#endif
        if(answer==6) {
#ifdef TYPE18
            if(state12()!=ABSENT12) return fail(L"规则已变化，未清理，未启动。");
            clean_old17(2);
#endif
            if(!install_image(TEMP_EXE,helper12,sizeof(helper12)) ||
               !install_image(DLL12,observer12,sizeof(observer12)))
                return fail(L"临时文件冲突或校验失败，未注册。请勿拔盘。");
            return 2;
        }
        if(answer!=7) return 0;
    }
    int dll=clean_image(DLL12,observer12,sizeof(observer12));
    int exe=clean_image(TEMP_EXE,helper12,sizeof(helper12));
#if defined(LINK17) || defined(MODE19)
    if(state==ABSENT12 && state12()==ABSENT12) {
        clean_old17(dll && exe);
        return 0;
    }
#endif
    MessageBoxW(0,dll && exe?L"已核对无匹配项，" VERSION_TEXT L" 临时文件已清理。":
        L"已核对无匹配项。文件占用或版本不同，未完全清理。",CAP,0x40000);
    return 0;
}

