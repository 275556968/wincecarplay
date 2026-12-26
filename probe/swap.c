// 1.0: two independent ARM processes. Only the USB-side launcher can stage the helper.
typedef unsigned int U;
typedef unsigned short W;
typedef unsigned char B;
typedef __WCHAR_TYPE__ C;
_Static_assert(sizeof(C)==2 && sizeof(void*)==4,"CE ABI");
extern U GetModuleFileNameW(void*,C*,U),GetModuleHandleW(const C*),GetLastError(void),GetTickCount(void);
extern void *GetProcAddressW(U,const C*);
extern int GetSystemMetrics(int);
extern U MessageBoxW(U,const C*,const C*,U);
extern U CreateFileW(const C*,U,U,void*,U,U,void*),CloseHandle(U);
extern U ReadFile(U,void*,U,U*,void*),WriteFile(U,const void*,U,U*,void*);
extern U WaitForSingleObject(U,U);
extern U CreateFileMappingW(U,void*,U,U,U,const C*);
extern void *MapViewOfFile(U,U,U,U,U);
extern U UnmapViewOfFile(void*);
#if defined(SD639) || defined(SD640) || defined(SD641) || defined(SD642) || defined(SD643) || defined(SD644) || defined(SD645) || defined(SD646) || defined(SD647) || defined(SD648) || defined(SD649) || defined(SD650) || defined(SD651) || defined(SD652)
#if !defined(NEXT637) && !defined(NEXT640) && !defined(NEXT641) && !defined(NEXT642) && !defined(NEXT643) && !defined(NEXT644) && !defined(NEXT645) && !defined(NEXT646) && !defined(NEXT647) && !defined(NEXT648) && !defined(NEXT649) && !defined(NEXT650) && !defined(NEXT651)
#error SD639..SD652 requires the network build
#endif
#define USB L"\\Storage Card\\CEProbe\\"
#else
#define USB L"\\USB Disk\\CEProbe\\"
#endif
#ifdef NEXT680
#if !defined(SD680) || !defined(NEXT679) || !defined(SD679) || !defined(NEXT678) || !defined(SD678) || !defined(NEXT677) || !defined(SD677) || !defined(NEXT676) || !defined(SD676) || !defined(NEXT675) || !defined(SD675) || !defined(NEXT674) || !defined(SD674) || !defined(NEXT673) || !defined(SD673) || !defined(NEXT672) || !defined(SD672) || !defined(NEXT671) || !defined(SD671) || !defined(NEXT670) || !defined(SD670) || !defined(NEXT669) || !defined(SD669) || !defined(NEXT668) || !defined(SD668) || !defined(NEXT667) || !defined(SD667) || !defined(NEXT666) || !defined(SD666) || !defined(NEXT665) || !defined(SD665) || !defined(NEXT664) || !defined(SD664) || !defined(NEXT663) || !defined(SD663) || !defined(NEXT662) || !defined(SD662) || !defined(NEXT661) || !defined(SD661) || !defined(NEXT660) || !defined(SD660) || !defined(NEXT659) || !defined(SD659) || !defined(NEXT658) || !defined(SD658) || !defined(SD657) || !defined(SD656) || !defined(SD655) || !defined(SD652)
#error 6.80 is a 6.79-based SD build only
#endif
#ifdef NEXT697
#if !defined(SD697) || !defined(NEXT696) || !defined(SD696)
#error 6.97 requires SD697 and NEXT695/SD695
#endif
#define TEMP_EXE L"\\Temp\\IPSD697.EXE"
#define CAP L"CEProbe 6.97 SD / carplay"
#define TAG 0x435036a1u
#define LAUNCHER L"IPNCM697.EXE"
#elif defined(NEXT696)
#if !defined(SD696) || !defined(NEXT695) || !defined(SD695)
#error 6.96 requires SD696 and NEXT695/SD695
#endif
#define TEMP_EXE L"\\Temp\\IPSD696.EXE"
#define CAP L"CEProbe 6.96 SD / carplay"
#define TAG 0x435036a0u
#define LAUNCHER L"IPNCM696.EXE"
#elif defined(NEXT695)
#if !defined(SD695) || !defined(NEXT694) || !defined(SD694)
#error 6.95 requires SD695 and NEXT694/SD694
#endif
#define TEMP_EXE L"\\Temp\\IPSD695.EXE"
#define CAP L"CEProbe 6.95 SD / carplay"
#define TAG 0x4350369fu
#define LAUNCHER L"IPNCM695.EXE"
#elif defined(NEXT694)
#if !defined(SD694) || !defined(NEXT693) || !defined(SD693)
#error 6.94 requires SD694 and NEXT693/SD693
#endif
#define TEMP_EXE L"\\Temp\\IPSD694.EXE"
#define CAP L"CEProbe 6.94 SD / carplay"
#define TAG 0x4350369eu
#define LAUNCHER L"IPNCM694.EXE"
#elif defined(NEXT693)
#if !defined(SD693) || !defined(NEXT692) || !defined(SD692)
#error 6.93 requires SD693 and NEXT692/SD692
#endif
#define TEMP_EXE L"\\Temp\\IPSD693.EXE"
#define CAP L"CEProbe 6.93 SD / carplay"
#define TAG 0x4350369du
#define LAUNCHER L"IPNCM693.EXE"
#elif defined(NEXT692)
#if !defined(SD692) || !defined(NEXT691) || !defined(SD691)
#error 6.92 requires SD692 and NEXT691/SD691
#endif
#define TEMP_EXE L"\\Temp\\IPSD692.EXE"
#define CAP L"CEProbe 6.92 SD / carplay"
#define TAG 0x4350369cu
#define LAUNCHER L"IPNCM692.EXE"
#elif defined(NEXT691)
#if !defined(SD691) || !defined(NEXT690) || !defined(SD690)
#error 6.91 requires SD691 and NEXT690/SD690
#endif
#define TEMP_EXE L"\\Temp\\IPSD691.EXE"
#define CAP L"CEProbe 6.91 SD / carplay"
#define TAG 0x4350369bu
#define LAUNCHER L"IPNCM691.EXE"
#elif defined(NEXT690)
#if !defined(SD690) || !defined(NEXT689) || !defined(SD689)
#error 6.90 requires SD690 and NEXT689/SD689
#endif
#define TEMP_EXE L"\\Temp\\IPSD690.EXE"
#define CAP L"CEProbe 6.90 SD / carplay"
#define TAG 0x4350369au
#define LAUNCHER L"IPNCM690.EXE"
#elif defined(NEXT689)
#if !defined(SD689) || !defined(NEXT688) || !defined(SD688)
#error 6.89 requires SD689 and NEXT688/SD688
#endif
#define TEMP_EXE L"\\Temp\\IPSD689.EXE"
#define CAP L"CEProbe 6.89 SD / carplay"
#define TAG 0x43503699u
#define LAUNCHER L"IPNCM689.EXE"
#elif defined(NEXT688)
#if !defined(SD688) || !defined(NEXT687) || !defined(SD687)
#error 6.88 requires SD688 and NEXT687/SD687
#endif
#define TEMP_EXE L"\\Temp\\IPSD688.EXE"
#define CAP L"CEProbe 6.88 SD / carplay"
#define TAG 0x43503698u
#define LAUNCHER L"IPNCM688.EXE"
#elif defined(NEXT687)
#if !defined(SD687) || !defined(NEXT686) || !defined(SD686)
#error 6.87 requires SD687 and NEXT686/SD686
#endif
#define TEMP_EXE L"\\Temp\\IPSD687.EXE"
#define CAP L"CEProbe 6.87 SD / carplay"
#define TAG 0x43503697u
#define LAUNCHER L"IPNCM687.EXE"
#elif defined(NEXT686)
#if !defined(SD686) || !defined(NEXT685) || !defined(SD685)
#error 6.86 requires SD686 and NEXT685/SD685
#endif
#define TEMP_EXE L"\\Temp\\IPSD686.EXE"
#define CAP L"CEProbe 6.86 SD / carplay"
#define TAG 0x43503696u
#define LAUNCHER L"IPNCM686.EXE"
#elif defined(NEXT685)
#if !defined(SD685) || !defined(NEXT684) || !defined(SD684)
#error 6.85 requires SD685 and NEXT684/SD684
#endif
#define TEMP_EXE L"\\Temp\\IPSD685.EXE"
#define CAP L"CEProbe 6.85 SD / carplay"
#define TAG 0x43503695u
#define LAUNCHER L"IPNCM685.EXE"
#elif defined(NEXT684)
#if !defined(SD684) || !defined(NEXT683) || !defined(SD683)
#error 6.84 requires SD684 and NEXT683/SD683
#endif
#define TEMP_EXE L"\\Temp\\IPSD684.EXE"
#define CAP L"CEProbe 6.84 SD / carplay"
#define TAG 0x43503694u
#define LAUNCHER L"IPNCM684.EXE"
#elif defined(NEXT683)
#define TEMP_EXE L"\\Temp\\IPSD683.EXE"
#define CAP L"CEProbe 6.83 SD / full-carplay"
#define TAG 0x43503693u
#define LAUNCHER L"IPNCM683.EXE"
#elif defined(NEXT682)
#if !defined(SD682) || !defined(NEXT681) || !defined(SD681)
#error 6.82 requires SD682 and NEXT681/SD681
#endif
#define TEMP_EXE L"\\Temp\\IPSD682.EXE"
#define CAP L"CEProbe 6.82 SD / stall-diag"
#define TAG 0x43503692u
#define LAUNCHER L"IPNCM682.EXE"
#elif defined(NEXT681)
#ifndef SD681
#error 6.81 requires SD681
#endif
#define TEMP_EXE L"\\Temp\\IPSD681.EXE"
#define CAP L"CEProbe 6.81 SD / single-touch"
#define TAG 0x43503691u
#define LAUNCHER L"IPNCM681.EXE"
#else
#define TEMP_EXE L"\\Temp\\IPSD680.EXE"
#define CAP L"CEProbe 6.80 SD / hwvid-recover"
#define TAG 0x43503690u
#define LAUNCHER L"IPNCM680.EXE"
#endif
#elif defined(NEXT679)
#if !defined(SD679) || !defined(NEXT678) || !defined(SD678) || !defined(NEXT677) || !defined(SD677) || !defined(NEXT676) || !defined(SD676) || !defined(NEXT675) || !defined(SD675) || !defined(NEXT674) || !defined(SD674) || !defined(NEXT673) || !defined(SD673) || !defined(NEXT672) || !defined(SD672) || !defined(NEXT671) || !defined(SD671) || !defined(NEXT670) || !defined(SD670) || !defined(NEXT669) || !defined(SD669) || !defined(NEXT668) || !defined(SD668) || !defined(NEXT667) || !defined(SD667) || !defined(NEXT666) || !defined(SD666) || !defined(NEXT665) || !defined(SD665) || !defined(NEXT664) || !defined(SD664) || !defined(NEXT663) || !defined(SD663) || !defined(NEXT662) || !defined(SD662) || !defined(NEXT661) || !defined(SD661) || !defined(NEXT660) || !defined(SD660) || !defined(NEXT659) || !defined(SD659) || !defined(NEXT658) || !defined(SD658) || !defined(SD657) || !defined(SD656) || !defined(SD655) || !defined(SD652)
#error 6.79 is a 6.78-based SD build only
#endif
#define TEMP_EXE L"\\Temp\\IPSD679.EXE"
#define CAP L"CEProbe 6.79 SD / h264-overlay"
#define TAG 0x43503689u
#define LAUNCHER L"IPNCM679.EXE"
#elif defined(NEXT678)
#if !defined(SD678) || !defined(NEXT677) || !defined(SD677) || !defined(NEXT676) || !defined(SD676) || !defined(NEXT675) || !defined(SD675) || !defined(NEXT674) || !defined(SD674) || !defined(NEXT673) || !defined(SD673) || !defined(NEXT672) || !defined(SD672) || !defined(NEXT671) || !defined(SD671) || !defined(NEXT670) || !defined(SD670) || !defined(NEXT669) || !defined(SD669) || !defined(NEXT668) || !defined(SD668) || !defined(NEXT667) || !defined(SD667) || !defined(NEXT666) || !defined(SD666) || !defined(NEXT665) || !defined(SD665) || !defined(NEXT664) || !defined(SD664) || !defined(NEXT663) || !defined(SD663) || !defined(NEXT662) || !defined(SD662) || !defined(NEXT661) || !defined(SD661) || !defined(NEXT660) || !defined(SD660) || !defined(NEXT659) || !defined(SD659) || !defined(NEXT658) || !defined(SD658) || !defined(SD657) || !defined(SD656) || !defined(SD655) || !defined(SD652)
#error 6.78 is a 6.77-based SD build only
#endif
#define TEMP_EXE L"\\Temp\\IPSD678.EXE"
#define CAP L"CEProbe 6.78 SD / cmd-viewarea"
#define TAG 0x43503688u
#define LAUNCHER L"IPNCM678.EXE"
#elif defined(NEXT677)
#if !defined(SD677) || !defined(NEXT676) || !defined(SD676) || !defined(NEXT675) || !defined(SD675) || !defined(NEXT674) || !defined(SD674) || !defined(NEXT673) || !defined(SD673) || !defined(NEXT672) || !defined(SD672) || !defined(NEXT671) || !defined(SD671) || !defined(NEXT670) || !defined(SD670) || !defined(NEXT669) || !defined(SD669) || !defined(NEXT668) || !defined(SD668) || !defined(NEXT667) || !defined(SD667) || !defined(NEXT666) || !defined(SD666) || !defined(NEXT665) || !defined(SD665) || !defined(NEXT664) || !defined(SD664) || !defined(NEXT663) || !defined(SD663) || !defined(NEXT662) || !defined(SD662) || !defined(NEXT661) || !defined(SD661) || !defined(NEXT660) || !defined(SD660) || !defined(NEXT659) || !defined(SD659) || !defined(NEXT658) || !defined(SD658) || !defined(SD657) || !defined(SD656) || !defined(SD655) || !defined(SD652)
#error 6.77 is a 6.76-based SD build only
#endif
#define TEMP_EXE L"\\Temp\\IPSD677.EXE"
#define CAP L"CEProbe 6.77 SD / 90s"
#define TAG 0x43503687u
#define LAUNCHER L"IPNCM677.EXE"
#elif defined(NEXT676)
#if !defined(SD676) || !defined(NEXT675) || !defined(SD675) || !defined(NEXT674) || !defined(SD674) || !defined(NEXT673) || !defined(SD673) || !defined(NEXT672) || !defined(SD672) || !defined(NEXT671) || !defined(SD671) || !defined(NEXT670) || !defined(SD670) || !defined(NEXT669) || !defined(SD669) || !defined(NEXT668) || !defined(SD668) || !defined(NEXT667) || !defined(SD667) || !defined(NEXT666) || !defined(SD666) || !defined(NEXT665) || !defined(SD665) || !defined(NEXT664) || !defined(SD664) || !defined(NEXT663) || !defined(SD663) || !defined(NEXT662) || !defined(SD662) || !defined(NEXT661) || !defined(SD661) || !defined(NEXT660) || !defined(SD660) || !defined(NEXT659) || !defined(SD659) || !defined(NEXT658) || !defined(SD658) || !defined(SD657) || !defined(SD656) || !defined(SD655) || !defined(SD652)
#error 6.76 is a 6.75-based SD build only
#endif
#define TEMP_EXE L"\\Temp\\IPSD676.EXE"
#define CAP L"CEProbe 6.76 SD / screen-decrypt"
#define TAG 0x43503686u
#define LAUNCHER L"IPNCM676.EXE"
#elif defined(NEXT675)
#if !defined(SD675) || !defined(NEXT674) || !defined(SD674) || !defined(NEXT673) || !defined(SD673) || !defined(NEXT672) || !defined(SD672) || !defined(NEXT671) || !defined(SD671) || !defined(NEXT670) || !defined(SD670) || !defined(NEXT669) || !defined(SD669) || !defined(NEXT668) || !defined(SD668) || !defined(NEXT667) || !defined(SD667) || !defined(NEXT666) || !defined(SD666) || !defined(NEXT665) || !defined(SD665) || !defined(NEXT664) || !defined(SD664) || !defined(NEXT663) || !defined(SD663) || !defined(NEXT662) || !defined(SD662) || !defined(NEXT661) || !defined(SD661) || !defined(NEXT660) || !defined(SD660) || !defined(NEXT659) || !defined(SD659) || !defined(NEXT658) || !defined(SD658) || !defined(SD657) || !defined(SD656) || !defined(SD655) || !defined(SD652)
#error 6.75 is a 6.74-based SD build only
#endif
#define TEMP_EXE L"\\Temp\\IPSD675.EXE"
#define CAP L"CEProbe 6.75 SD / timeline"
#define TAG 0x43503685u
#define LAUNCHER L"IPNCM675.EXE"
#elif defined(NEXT674)
#if !defined(SD674) || !defined(NEXT673) || !defined(SD673) || !defined(NEXT672) || !defined(SD672) || !defined(NEXT671) || !defined(SD671) || !defined(NEXT670) || !defined(SD670) || !defined(NEXT669) || !defined(SD669) || !defined(NEXT668) || !defined(SD668) || !defined(NEXT667) || !defined(SD667) || !defined(NEXT666) || !defined(SD666) || !defined(NEXT665) || !defined(SD665) || !defined(NEXT664) || !defined(SD664) || !defined(NEXT663) || !defined(SD663) || !defined(NEXT662) || !defined(SD662) || !defined(NEXT661) || !defined(SD661) || !defined(NEXT660) || !defined(SD660) || !defined(NEXT659) || !defined(SD659) || !defined(NEXT658) || !defined(SD658) || !defined(SD657) || !defined(SD656) || !defined(SD655) || !defined(SD652)
#error 6.74 is a 6.73-based SD build only
#endif
#define TEMP_EXE L"\\Temp\\IPSD674.EXE"
#define CAP L"CEProbe 6.74 SD / screen-meta"
#define TAG 0x43503684u
#define LAUNCHER L"IPNCM674.EXE"
#elif defined(NEXT673)
#if !defined(SD673) || !defined(NEXT672) || !defined(SD672) || !defined(NEXT671) || !defined(SD671) || !defined(NEXT670) || !defined(SD670) || !defined(NEXT669) || !defined(SD669) || !defined(NEXT668) || !defined(SD668) || !defined(NEXT667) || !defined(SD667) || !defined(NEXT666) || !defined(SD666) || !defined(NEXT665) || !defined(SD665) || !defined(NEXT664) || !defined(SD664) || !defined(NEXT663) || !defined(SD663) || !defined(NEXT662) || !defined(SD662) || !defined(NEXT661) || !defined(SD661) || !defined(NEXT660) || !defined(SD660) || !defined(NEXT659) || !defined(SD659) || !defined(NEXT658) || !defined(SD658) || !defined(SD657) || !defined(SD656) || !defined(SD655) || !defined(SD652)
#error 6.73 is a 6.72-based SD build only
#endif
#define TEMP_EXE L"\\Temp\\IPSD673.EXE"
#define CAP L"CEProbe 6.73 SD / full-duplex"
#define TAG 0x43503683u
#define LAUNCHER L"IPNCM673.EXE"
#elif defined(NEXT672)
#if !defined(SD672) || !defined(NEXT671) || !defined(SD671) || !defined(NEXT670) || !defined(SD670) || !defined(NEXT669) || !defined(SD669) || !defined(NEXT668) || !defined(SD668) || !defined(NEXT667) || !defined(SD667) || !defined(NEXT666) || !defined(SD666) || !defined(NEXT665) || !defined(SD665) || !defined(NEXT664) || !defined(SD664) || !defined(NEXT663) || !defined(SD663) || !defined(NEXT662) || !defined(SD662) || !defined(NEXT661) || !defined(SD661) || !defined(NEXT660) || !defined(SD660) || !defined(NEXT659) || !defined(SD659) || !defined(NEXT658) || !defined(SD658) || !defined(SD657) || !defined(SD656) || !defined(SD655) || !defined(SD652)
#error 6.72 is a 6.71-based SD build only
#endif
#define TEMP_EXE L"\\Temp\\IPSD672.EXE"
#define CAP L"CEProbe 6.72 SD / p7b-keep"
#define TAG 0x43503682u
#define LAUNCHER L"IPNCM672.EXE"
#elif defined(NEXT671)
#if !defined(SD671) || !defined(NEXT670) || !defined(SD670) || !defined(NEXT669) || !defined(SD669) || !defined(NEXT668) || !defined(SD668) || !defined(NEXT667) || !defined(SD667) || !defined(NEXT666) || !defined(SD666) || !defined(NEXT665) || !defined(SD665) || !defined(NEXT664) || !defined(SD664) || !defined(NEXT663) || !defined(SD663) || !defined(NEXT662) || !defined(SD662) || !defined(NEXT661) || !defined(SD661) || !defined(NEXT660) || !defined(SD660) || !defined(NEXT659) || !defined(SD659) || !defined(NEXT658) || !defined(SD658) || !defined(SD657) || !defined(SD656) || !defined(SD655) || !defined(SD652)
#error 6.71 is a 6.70-based SD build only
#endif
#define TEMP_EXE L"\\Temp\\IPSD671.EXE"
#define CAP L"CEProbe 6.71 SD / p7b-wrap"
#define TAG 0x43503681u
#define LAUNCHER L"IPNCM671.EXE"
#elif defined(NEXT670)
#if !defined(SD670) || !defined(NEXT669) || !defined(SD669) || !defined(NEXT668) || !defined(SD668) || !defined(NEXT667) || !defined(SD667) || !defined(NEXT666) || !defined(SD666) || !defined(NEXT665) || !defined(SD665) || !defined(NEXT664) || !defined(SD664) || !defined(NEXT663) || !defined(SD663) || !defined(NEXT662) || !defined(SD662) || !defined(NEXT661) || !defined(SD661) || !defined(NEXT660) || !defined(SD660) || !defined(NEXT659) || !defined(SD659) || !defined(NEXT658) || !defined(SD658) || !defined(SD657) || !defined(SD656) || !defined(SD655) || !defined(SD652)
#error 6.70 is a 6.69-based SD build only
#endif
#define TEMP_EXE L"\\Temp\\IPSD670.EXE"
#define CAP L"CEProbe 6.70 SD / p7b-sap"
#define TAG 0x43503680u
#define LAUNCHER L"IPNCM670.EXE"
#elif defined(NEXT669)
#if !defined(SD669) || !defined(NEXT668) || !defined(SD668) || !defined(NEXT667) || !defined(SD667) || !defined(NEXT666) || !defined(SD666) || !defined(NEXT665) || !defined(SD665) || !defined(NEXT664) || !defined(SD664) || !defined(NEXT663) || !defined(SD663) || !defined(NEXT662) || !defined(SD662) || !defined(NEXT661) || !defined(SD661) || !defined(NEXT660) || !defined(SD660) || !defined(NEXT659) || !defined(SD659) || !defined(NEXT658) || !defined(SD658) || !defined(SD657) || !defined(SD656) || !defined(SD655) || !defined(SD652)
#error 6.69 is a 6.68-based SD build only
#endif
#define TEMP_EXE L"\\Temp\\IPSD669.EXE"
#define CAP L"CEProbe 6.69 SD / proto-align"
#define TAG 0x43503679u
#define LAUNCHER L"IPNCM669.EXE"
#elif defined(NEXT668)
#if !defined(SD668) || !defined(NEXT667) || !defined(SD667) || !defined(NEXT666) || !defined(SD666) || !defined(NEXT665) || !defined(SD665) || !defined(NEXT664) || !defined(SD664) || !defined(NEXT663) || !defined(SD663) || !defined(NEXT662) || !defined(SD662) || !defined(NEXT661) || !defined(SD661) || !defined(NEXT660) || !defined(SD660) || !defined(NEXT659) || !defined(SD659) || !defined(NEXT658) || !defined(SD658) || !defined(SD657) || !defined(SD656) || !defined(SD655) || !defined(SD652)
#error 6.68 is a 6.67-based SD build only
#endif
#define TEMP_EXE L"\\Temp\\IPSD668.EXE"
#define CAP L"CEProbe 6.68 SD / startup state"
#define TAG 0x43503678u
#define LAUNCHER L"IPNCM668.EXE"
#elif defined(NEXT667)
#if !defined(SD667) || !defined(NEXT666) || !defined(SD666) || !defined(NEXT665) || !defined(SD665) || !defined(SD664) || !defined(SD663) || !defined(SD662) || !defined(SD661) || !defined(SD660) || !defined(SD659) || !defined(SD658) || !defined(SD657) || !defined(SD656) || !defined(SD655) || !defined(SD652) || !defined(NEXT664) || !defined(NEXT663) || !defined(NEXT662) || !defined(NEXT661) || !defined(NEXT660) || !defined(NEXT659) || !defined(NEXT658)
#error 6.67 is a 6.66-based SD build only
#endif
#define TEMP_EXE L"\\Temp\\IPSD667.EXE"
#define CAP L"CEProbe 6.67 SD / M4 trace"
#define TAG 0x43503677u
#define LAUNCHER L"IPNCM667.EXE"
#elif defined(NEXT666)
#if !defined(SD666) || !defined(NEXT665) || !defined(SD665) || !defined(SD664) || !defined(SD663) || !defined(SD662) || !defined(SD661) || !defined(SD660) || !defined(SD659) || !defined(SD658) || !defined(SD657) || !defined(SD656) || !defined(SD655) || !defined(SD652) || !defined(NEXT664) || !defined(NEXT663) || !defined(NEXT662) || !defined(NEXT661) || !defined(NEXT660) || !defined(NEXT659) || !defined(NEXT658)
#error 6.66 is a 6.65-based SD build only
#endif
#define TEMP_EXE L"\\Temp\\IPSD666.EXE"
#define CAP L"CEProbe 6.66 SD / startup trace"
#define TAG 0x43503676u
#define LAUNCHER L"IPNCM666.EXE"
#elif defined(NEXT665)
#if !defined(SD665) || !defined(SD664) || !defined(SD663) || !defined(SD662) || !defined(SD661) || !defined(SD660) || !defined(SD659) || !defined(SD658) || !defined(SD657) || !defined(SD656) || !defined(SD655) || !defined(SD652) || !defined(NEXT664) || !defined(NEXT663) || !defined(NEXT662) || !defined(NEXT661) || !defined(NEXT660) || !defined(NEXT659) || !defined(NEXT658)
#error 6.65 is a 6.64-based SD build only
#endif
#define TEMP_EXE L"\\Temp\\IPSD665.EXE"
#define CAP L"CEProbe 6.65 SD / async-m3 + pre-srp"
#define TAG 0x43503675u
#define LAUNCHER L"IPNCM665.EXE"
#elif defined(NEXT664)
#if !defined(SD664) || !defined(SD663) || !defined(SD662) || !defined(SD661) || !defined(SD660) || !defined(SD659) || !defined(SD658) || !defined(SD657) || !defined(SD656) || !defined(SD655) || !defined(SD652) || !defined(NEXT663) || !defined(NEXT662) || !defined(NEXT661) || !defined(NEXT660) || !defined(NEXT659) || !defined(NEXT658)
#error 6.64 is a 6.63-based SD build only
#endif
#define TEMP_EXE L"\\Temp\\IPSD664.EXE"
#define CAP L"CEProbe 6.64 SD / pre-srp + post-v6"
#define TAG 0x43503674u
#define LAUNCHER L"IPNCM664.EXE"
#elif defined(NEXT663)
#if !defined(SD663) || !defined(SD662) || !defined(SD661) || !defined(SD660) || !defined(SD659) || !defined(SD658) || !defined(SD657) || !defined(SD656) || !defined(SD655) || !defined(SD652) || !defined(NEXT662) || !defined(NEXT661) || !defined(NEXT660) || !defined(NEXT659) || !defined(NEXT658)
#error 6.63 is a 6.62-based SD build only
#endif
#define TEMP_EXE L"\\Temp\\IPSD663.EXE"
#define CAP L"CEProbe 6.63 SD / post-accept v6 class"
#define TAG 0x43503673u
#define LAUNCHER L"IPNCM663.EXE"
#elif defined(NEXT662)
#if !defined(SD662) || !defined(SD661) || !defined(SD660) || !defined(SD659) || !defined(SD658) || !defined(SD657) || !defined(SD656) || !defined(SD655) || !defined(SD652) || !defined(NEXT661) || !defined(NEXT660) || !defined(NEXT659) || !defined(NEXT658)
#error 6.62 is a 6.61-based SD build only
#endif
#define TEMP_EXE L"\\Temp\\IPSD662.EXE"
#define CAP L"CEProbe 6.62 SD / synack + ack-win"
#define TAG 0x43503672u
#define LAUNCHER L"IPNCM662.EXE"
#elif defined(NEXT661)
#if !defined(SD661) || !defined(SD660) || !defined(SD659) || !defined(SD658) || !defined(SD657) || !defined(SD656) || !defined(SD655) || !defined(SD652) || !defined(NEXT660) || !defined(NEXT659) || !defined(NEXT658)
#error 6.61 is a 6.60-based SD build only
#endif
#define TEMP_EXE L"\\Temp\\IPSD661.EXE"
#define CAP L"CEProbe 6.61 SD / ns-attr + post-acc"
#define TAG 0x43503671u
#define LAUNCHER L"IPNCM661.EXE"
#elif defined(NEXT660)
#if !defined(SD660) || !defined(SD659) || !defined(SD658) || !defined(SD657) || !defined(SD656) || !defined(SD655) || !defined(SD652) || !defined(NEXT659) || !defined(NEXT658)
#error 6.60 is a 6.59-based SD build only
#endif
#define TEMP_EXE L"\\Temp\\IPSD660.EXE"
#define CAP L"CEProbe 6.60 SD / peer-first ND + 60s"
#define TAG 0x43503670u
#define LAUNCHER L"IPNCM660.EXE"
#elif defined(NEXT659)
#if !defined(SD659) || !defined(SD658) || !defined(SD657) || !defined(SD656) || !defined(SD655) || !defined(SD652) || !defined(NEXT658)
#error 6.59 is a 6.58-based SD build only
#endif
#define TEMP_EXE L"\\Temp\\IPSD659.EXE"
#define CAP L"CEProbe 6.59 SD / single-start + 60s"
#define TAG 0x4350366fu
#define LAUNCHER L"IPNCM659.EXE"
#elif defined(NEXT658)
#if !defined(SD658) || !defined(SD657) || !defined(SD656) || !defined(SD655) || !defined(SD652) || !defined(NEXT657)
#error 6.58 is a 6.57-based SD build only
#endif
#define TEMP_EXE L"\\Temp\\IPSD658.EXE"
#define CAP L"CEProbe 6.58 SD / auth-setup + 60s"
#define TAG 0x4350366eu
#define LAUNCHER L"IPNCM658.EXE"
#elif defined(NEXT657)
#if !defined(SD657) || !defined(SD656) || !defined(SD655) || !defined(SD652) || !defined(NEXT656)
#error 6.57 is a 6.56-based SD build only
#endif
#define TEMP_EXE L"\\Temp\\IPSD657.EXE"
#define CAP L"CEProbe 6.57 SD / live-wnd + rtsp-hdr"
#define TAG 0x4350366du
#define LAUNCHER L"IPNCM657.EXE"
#elif defined(NEXT656)
#if !defined(SD656) || !defined(SD655) || !defined(SD652) || !defined(NEXT655)
#error 6.56 is a 6.55-based SD build only
#endif
#define TEMP_EXE L"\\Temp\\IPSD656.EXE"
#define CAP L"CEProbe 6.56 SD / post-M4 + auth-setup"
#define TAG 0x4350366cu
#define LAUNCHER L"IPNCM656.EXE"
#elif defined(NEXT655)
#if !defined(SD655) || !defined(SD652) || !defined(NEXT654)
#error 6.55 is a 6.54-based SD build only
#endif
#define TEMP_EXE L"\\Temp\\IPSD655.EXE"
#define CAP L"CEProbe 6.55 SD / pair-verify + HAP"
#define TAG 0x4350366bu
#define LAUNCHER L"IPNCM655.EXE"
#elif defined(NEXT654)
#if !defined(SD654) || !defined(SD652) || !defined(NEXT653)
#error 6.54 is a 6.53-based SD diagnostic only
#endif
#define TEMP_EXE L"\\Temp\\IPSD654.EXE"
#define CAP L"CEProbe 6.54 SD / TCP first data and RST"
#define TAG 0x4350366au
#define LAUNCHER L"IPNCM654.EXE"
#elif defined(NEXT653)
#if !defined(SD653) || !defined(SD652) || !defined(NEXT652)
#error 6.53 is a 6.52-based SD diagnostic only
#endif
#define TEMP_EXE L"\\Temp\\IPSD653.EXE"
#define CAP L"CEProbe 6.53 SD / TCP reply delivery"
#define TAG 0x43503669u
#define LAUNCHER L"IPNCM653.EXE"
#elif defined(NEXT652)
#if !defined(SD652) || !defined(NEXT651)
#error 6.52 is a 6.51-based SD diagnostic only
#endif
#define TEMP_EXE L"\\Temp\\IPSD652.EXE"
#define CAP L"CEProbe 6.52 SD / first TCP data"
#define TAG 0x43503668u
#define LAUNCHER L"IPNCM652.EXE"
#elif defined(NEXT651)
#ifdef SD651
#define TEMP_EXE L"\\Temp\\IPSD651.EXE"
#define CAP L"CEProbe 6.51 SD / m4-mfi+pair-setup"
#else
#define TEMP_EXE L"\\Temp\\IPRUN651.EXE"
#define CAP L"CEProbe 6.51 / m4-mfi+pair-setup"
#endif
#define TAG 0x43503667u
#define LAUNCHER L"IPNCM651.EXE"
#elif defined(NEXT650)
#ifdef SD650
#define TEMP_EXE L"\\Temp\\IPSD650.EXE"
#define CAP L"CEProbe 6.50 SD / ndseed+pair-setup"
#else
#define TEMP_EXE L"\\Temp\\IPRUN650.EXE"
#define CAP L"CEProbe 6.50 / ndseed+pair-setup"
#endif
#define TAG 0x43503666u
#define LAUNCHER L"IPNCM650.EXE"
#elif defined(NEXT649)
#ifdef SD649
#define TEMP_EXE L"\\Temp\\IPSD649.EXE"
#define CAP L"CEProbe 6.49 SD / pair-setup"
#else
#define TEMP_EXE L"\\Temp\\IPRUN649.EXE"
#define CAP L"CEProbe 6.49 / pair-setup"
#endif
#define TAG 0x43503665u
#define LAUNCHER L"IPNCM649.EXE"
#elif defined(NEXT648)
#ifdef SD648
#define TEMP_EXE L"\\Temp\\IPSD648.EXE"
#define CAP L"CEProbe 6.48 SD / postacc+rtsp"
#else
#define TEMP_EXE L"\\Temp\\IPRUN648.EXE"
#define CAP L"CEProbe 6.48 / postacc+rtsp"
#endif
#define TAG 0x43503664u
#define LAUNCHER L"IPNCM648.EXE"
#elif defined(NEXT647)
#ifdef SD647
#define TEMP_EXE L"\\Temp\\IPSD647.EXE"
#define CAP L"CEProbe 6.47 SD / fe80::2+nonip"
#else
#define TEMP_EXE L"\\Temp\\IPRUN647.EXE"
#define CAP L"CEProbe 6.47 / fe80::2+nonip"
#endif
#define TAG 0x43503663u
#define LAUNCHER L"IPNCM647.EXE"
#elif defined(NEXT646)
#ifdef SD646
#define TEMP_EXE L"\\Temp\\IPSD646.EXE"
#define CAP L"CEProbe 6.46 SD / cfg6 ctrl+int87"
#else
#define TEMP_EXE L"\\Temp\\IPRUN646.EXE"
#define CAP L"CEProbe 6.46 / cfg6 ctrl+int87"
#endif
#define TAG 0x43503662u
#define LAUNCHER L"IPNCM646.EXE"
#elif defined(NEXT645)
#ifdef SD645
#define TEMP_EXE L"\\Temp\\IPSD645.EXE"
#define CAP L"CEProbe 6.45 SD / cfg6 IF4 sched"
#else
#define TEMP_EXE L"\\Temp\\IPRUN645.EXE"
#define CAP L"CEProbe 6.45 / cfg6 IF4 sched"
#endif
#define TAG 0x43503661u
#define LAUNCHER L"IPNCM645.EXE"
#elif defined(NEXT644)
#ifdef SD644
#define TEMP_EXE L"\\Temp\\IPSD644.EXE"
#define CAP L"CEProbe 6.44 SD / cfg6 IF4 lwIP"
#else
#define TEMP_EXE L"\\Temp\\IPRUN644.EXE"
#define CAP L"CEProbe 6.44 / cfg6 IF4 lwIP"
#endif
#define TAG 0x43503660u
#define LAUNCHER L"IPNCM644.EXE"
#elif defined(NEXT643)
#ifdef SD643
#define TEMP_EXE L"\\Temp\\IPSD643.EXE"
#define CAP L"CEProbe 6.43 SD / iAP2 + lwIP timing"
#else
#define TEMP_EXE L"\\Temp\\IPRUN643.EXE"
#define CAP L"CEProbe 6.43 / iAP2 + lwIP timing"
#endif
#define TAG 0x4350365Fu
#define LAUNCHER L"IPNCM643.EXE"
#elif defined(NEXT642)
#ifdef SD642
#define TEMP_EXE L"\\Temp\\IPSD642.EXE"
#define CAP L"CEProbe 6.42 SD / iAP2 + lwIP timing"
#else
#define TEMP_EXE L"\\Temp\\IPRUN642.EXE"
#define CAP L"CEProbe 6.42 / iAP2 + lwIP timing"
#endif
#define TAG 0x4350365Eu
#define LAUNCHER L"IPNCM642.EXE"
#elif defined(NEXT641)
#ifdef SD641
#define TEMP_EXE L"\\Temp\\IPSD641.EXE"
#define CAP L"CEProbe 6.41 SD / iAP2 + lwIP timing"
#else
#define TEMP_EXE L"\\Temp\\IPRUN641.EXE"
#define CAP L"CEProbe 6.41 / iAP2 + lwIP timing"
#endif
#define TAG 0x4350365Du
#define LAUNCHER L"IPNCM641.EXE"
#elif defined(NEXT640)
#ifdef SD640
#define TEMP_EXE L"\\Temp\\IPSD640.EXE"
#define CAP L"CEProbe 6.40 SD / iAP2 + lwIP timing"
#else
#define TEMP_EXE L"\\Temp\\IPRUN640.EXE"
#define CAP L"CEProbe 6.40 / iAP2 + lwIP timing"
#endif
#define TAG 0x4350365Cu
#define LAUNCHER L"IPNCM640.EXE"
#elif defined(NEXT637)
#if defined(SD639) || defined(SD640) || defined(SD641)
#define TEMP_EXE L"\\Temp\\IPSD639.EXE"
#define CAP L"CEProbe 6.39 SD / iAP2 + lwIP"
#else
#define TEMP_EXE L"\\Temp\\IPRUN637.EXE"
#define CAP L"CEProbe 6.37 / iAP2 + lwIP"
#endif
#define TAG 0x43503658u
#define LAUNCHER L"IPNCM37.EXE"
#elif defined(NEXT629)
#define TEMP_EXE L"\\Temp\\IPRUN629.EXE"
#define CAP L"CEProbe 6.29 / USB 借用 IN 管道"
#define TAG 0x43503654u
#define LAUNCHER L"IPNCM29.EXE"
#elif defined(NEXT628)
#define TEMP_EXE L"\\Temp\\IPRUN628.EXE"
#define CAP L"CEProbe 6.28 / USB 首套 NCM 2/3"
#define TAG 0x43503653u
#define LAUNCHER L"IPNCM28.EXE"
#elif defined(NEXT627)
#define TEMP_EXE L"\\Temp\\IPRUN627.EXE"
#define CAP L"CEProbe 6.27 / USB 先就绪 30 秒窗口"
#define TAG 0x43503652u
#define LAUNCHER L"IPNCM27.EXE"
#elif defined(NEXT626)
#define TEMP_EXE L"\\Temp\\IPRUN626.EXE"
#define CAP L"CEProbe 6.26 / USB 记录名称"
#define TAG 0x43503651u
#define LAUNCHER L"IPNCM26.EXE"
#elif defined(NEXT625)
#define TEMP_EXE L"\\Temp\\IPRUN625.EXE"
#define CAP L"CEProbe 6.25 / USB 记录统计"
#define TAG 0x43503650u
#define LAUNCHER L"IPNCM25.EXE"
#elif defined(NEXT624)
#define TEMP_EXE L"\\Temp\\IPRUN624.EXE"
#define CAP L"CEProbe 6.24 / USB 记录统计"
#define TAG 0x4350364fu
#define LAUNCHER L"IPNCM24.EXE"
#elif defined(NEXT623)
#define TEMP_EXE L"\\Temp\\IPRUN623.EXE"
#define CAP L"CEProbe 6.23 / USB 公告统计"
#define TAG 0x4350364eu
#define LAUNCHER L"IPNCM23.EXE"
#elif defined(NEXT622)
#define TEMP_EXE L"\\Temp\\IPRUN622.EXE"
#define CAP L"CEProbe 6.22 / USB 服务公告"
#define TAG 0x4350364du
#define LAUNCHER L"IPNCM22.EXE"
#elif defined(NEXT621)
#define TEMP_EXE L"\\Temp\\IPRUN621.EXE"
#define CAP L"CEProbe 6.21 / USB 回应核对"
#define TAG 0x4350364cu
#define LAUNCHER L"IPNCM21.EXE"
#elif defined(NEXT620)
#define TEMP_EXE L"\\Temp\\IPRUN620.EXE"
#define CAP L"CEProbe 6.20 / USB 地址来源对照"
#define TAG 0x4350364bu
#define LAUNCHER L"IPNCM20.EXE"
#elif defined(NEXT619)
#define TEMP_EXE L"\\Temp\\IPRUN619.EXE"
#define CAP L"CEProbe 6.19 / USB 地址核对"
#define TAG 0x4350364au
#define LAUNCHER L"IPNCM19.EXE"
#elif defined(NEXT618)
#define TEMP_EXE L"\\Temp\\IPRUN618.EXE"
#define CAP L"CEProbe 6.18 / USB 接口声明对照"
#define TAG 0x43503649u
#define LAUNCHER L"IPNCM18.EXE"
#elif defined(NEXT617)
#define TEMP_EXE L"\\Temp\\IPRUN617.EXE"
#define CAP L"CEProbe 6.17 / NCM A/B"
#define TAG 0x43503648u
#define LAUNCHER L"IPNCM17.EXE"
#elif defined(NEXT616)
#define TEMP_EXE L"\\Temp\\IPRUN616.EXE"
#define CAP L"CEProbe 6.16 / NCM 复用管道"
#define TAG 0x43503647u
#define LAUNCHER L"IPNCM16.EXE"
#elif defined(NEXT615)
#define TEMP_EXE L"\\Temp\\IPRUN615.EXE"
#define CAP L"CEProbe 6.15 / NCM3"
#define TAG 0x43503646u
#define LAUNCHER L"IPNCM3.EXE"
#elif defined(NEXT614)
#define TEMP_EXE L"\\Temp\\IPRUN614.EXE"
#define CAP L"CEProbe 6.14 / RTSP /info"
#define TAG 0x43503645u
#define LAUNCHER L"IPRTSP.EXE"
#elif defined(NEXT613)
#define TEMP_EXE L"\\Temp\\IPRUN613.EXE"
#define CAP L"CEProbe 6.13 / 定时重发"
#define TAG 0x43503644u
#define LAUNCHER L"IPTIMER.EXE"
#elif defined(NEXT612)
#define TEMP_EXE L"\\Temp\\IPRUN612.EXE"
#define CAP L"CEProbe 6.12 / 启动重发"
#define TAG 0x43503643u
#define LAUNCHER L"IPRESEND.EXE"
#elif defined(NEXT611)
#define TEMP_EXE L"\\Temp\\IPRUN611.EXE"
#define CAP L"CEProbe 6.11 / NA 长度修正"
#define TAG 0x43503642u
#define LAUNCHER L"IPNAFIX.EXE"
#elif defined(NEXT610)
#define TEMP_EXE L"\\Temp\\IPRUN610.EXE"
#define CAP L"CEProbe 6.10 / NCM 对端探测"
#define TAG 0x43503641u
#define LAUNCHER L"IPPING.EXE"
#elif defined(NEXT69)
#define TEMP_EXE L"\\Temp\\IPRUN69.EXE"
#define CAP L"CEProbe 6.9  /  mDNS 公告"
#define TAG 0x43503639u
#define LAUNCHER L"IPANNOUN.EXE"
#elif defined(NEXT68)
#define TEMP_EXE L"\\Temp\\IPRUN68.EXE"
#define CAP L"CEProbe 6.8  /  mDNS 服务"
#define TAG 0x43503638u
#define LAUNCHER L"IPSERV.EXE"
#elif defined(NEXT67)
#define TEMP_EXE L"\\Temp\\IPRUN67.EXE"
#define CAP L"CEProbe 6.7  /  Bonjour"
#define TAG 0x43503637u
#define LAUNCHER L"IPBONJ.EXE"
#elif defined(NEXT66)
#define TEMP_EXE L"\\Temp\\IPRUN66.EXE"
#define CAP L"CEProbe 6.6  /  NCM mDNS"
#define TAG 0x43503636u
#define LAUNCHER L"IPMDNS.EXE"
#elif defined(NEXT65)
#define TEMP_EXE L"\\Temp\\IPRUN65.EXE"
#define CAP L"CEProbe 6.5  /  NCM IPv6"
#define TAG 0x43503635u
#define LAUNCHER L"IPNET65.EXE"
#elif defined(NEXT64)
#define TEMP_EXE L"\\Temp\\IPRUN64.EXE"
#define CAP L"CEProbe 6.4  /  iAP2 启动探测"
#define TAG 0x43503634u
#define LAUNCHER L"IPSTART.EXE"
#elif defined(NEXT63)
#define TEMP_EXE L"\\Temp\\IPRUN63.EXE"
#define CAP L"CEProbe 6.3  /  iAP2 后续消息"
#define TAG 0x43503633u
#define LAUNCHER L"IPTRACE.EXE"
#elif defined(NEXT62)
#define TEMP_EXE L"\\Temp\\IPRUN62.EXE"
#define CAP L"CEProbe 6.2  /  iAP2 可用性"
#define TAG 0x43503632u
#define LAUNCHER L"IPAVAIL.EXE"
#elif defined(NEXT61)
#define TEMP_EXE L"\\Temp\\IPRUN61.EXE"
#define CAP L"CEProbe 6.1  /  iAP2 识别字段"
#define TAG 0x43503631u
#define LAUNCHER L"IPNEXT61.EXE"
#elif defined(NEXT60)
#define TEMP_EXE L"\\Temp\\IPRUN60.EXE"
#define CAP L"CEProbe 6.0  /  iAP2 认证后识别"
#define TAG 0x43503630u
#define LAUNCHER L"IPNEXT.EXE"
#elif defined(V1AUTH59)
#define TEMP_EXE L"\\Temp\\IPRUN59.EXE"
#define CAP L"CEProbe 5.9  /  iAP2 v1 MFi 认证"
#define TAG 0x43503539u
#define LAUNCHER L"IPDAUTH.EXE"
#elif defined(V158)
#define TEMP_EXE L"\\Temp\\IPRUN58.EXE"
#define CAP L"CEProbe 5.8  /  iAP2 控制会话 v1"
#define TAG 0x43503538u
#define LAUNCHER L"IPVONE.EXE"
#elif defined(POWER57)
#define TEMP_EXE L"\\Temp\\IPRUN57.EXE"
#define CAP L"CEProbe 5.7  /  iAP2 电量列表"
#define TAG 0x43503537u
#define LAUNCHER L"IPBATT.EXE"
#elif defined(CAPS56)
#define TEMP_EXE L"\\Temp\\IPRUN56.EXE"
#define CAP L"CEProbe 5.6  /  iAP2 设备识别"
#define TAG 0x43503536u
#define LAUNCHER L"IPCAP.EXE"
#elif defined(MFI55)
#define TEMP_EXE L"\\Temp\\IPRUN55.EXE"
#define CAP L"CEProbe 5.5  /  iAP2 MFi 认证"
#define TAG 0x43503535u
#define LAUNCHER L"IPMFI.EXE"
#elif defined(POST54)
#define TEMP_EXE L"\\Temp\\IPRUN54.EXE"
#define CAP L"CEProbe 5.4  /  iAP2 设备识别"
#define TAG 0x43503534u
#define LAUNCHER L"IPPOST.EXE"
#elif defined(INIT53)
#define TEMP_EXE L"\\Temp\\IPRUN53.EXE"
#define CAP L"CEProbe 5.3  /  iAP2 设备识别"
#define TAG 0x43503533u
#define LAUNCHER L"IPINIT.EXE"
#elif defined(DESC52)
#define TEMP_EXE L"\\Temp\\IPRUN52.EXE"
#define CAP L"CEProbe 5.2  /  iAP2 设备识别"
#define TAG 0x43503532u
#define LAUNCHER L"IPDESC.EXE"
#elif defined(IDENT51)
#define TEMP_EXE L"\\Temp\\IPRUN51.EXE"
#define CAP L"CEProbe 5.1  /  iAP2 设备识别"
#define TAG 0x43503531u
#define LAUNCHER L"IPIDEN.EXE"
#elif defined(CSM50)
#define TEMP_EXE L"\\Temp\\IPRUN50.EXE"
#define CAP L"CEProbe 5.0  /  iAP2 控制接收"
#define TAG 0x43503530u
#define LAUNCHER L"IPICSM.EXE"
#elif defined(ISYN49)
#define TEMP_EXE L"\\Temp\\IPRUN49.EXE"
#define CAP L"CEProbe 4.9  /  iAP2 同步"
#define TAG 0x43503439u
#define LAUNCHER L"IPISYN.EXE"
#elif defined(KTLS48)
#define TEMP_EXE L"\\Temp\\IPRUN48.EXE"
#define CAP L"CEProbe 4.8  /  CarKit TLS"
#define TAG 0x43503438u
#define LAUNCHER L"IPKTLS.EXE"
#elif defined(KIT47)
#define TEMP_EXE L"\\Temp\\IPRUN47.EXE"
#define CAP L"CEProbe 4.7  /  CarKit"
#define TAG 0x43503437u
#define LAUNCHER L"IPKIT.EXE"
#elif defined(PAIR46)
#define TEMP_EXE L"\\Temp\\IPRUN46.EXE"
#define CAP L"CEProbe 4.6  /  Lockdown TLS"
#define TAG 0x43503436u
#define LAUNCHER L"IPPAIR.EXE"
#elif defined(PUBLIC40)
#define TEMP_EXE L"\\Temp\\IPRUN40.EXE"
#define CAP L"CEProbe 4.0  /  USBMUX"
#define TAG 0x43503430u
#define LAUNCHER L"IPPUB.EXE"
#elif defined(FLOW44)
#define TEMP_EXE L"\\Temp\\IPRUN44.EXE"
#define CAP L"CEProbe 4.4  /  USBMUX"
#define TAG 0x43503434u
#define LAUNCHER L"IPFLOW.EXE"
#elif defined(CONTROL39)
#define TEMP_EXE L"\\Temp\\IPRUN39.EXE"
#define CAP L"CEProbe 3.9  /  USBMUX"
#define TAG 0x43503339u
#define LAUNCHER L"IPWIRED.EXE"
#elif defined(COEX29)
#define TEMP_EXE L"\\Temp\\IPRUN29.EXE"
#define CAP L"CEProbe 2.9  /  USBMUX"
#define TAG 0x43503239u
#define LAUNCHER L"IPCOEX.EXE"
#elif defined(COMBO28)
#define TEMP_EXE L"\\Temp\\IPRUN28.EXE"
#define CAP L"CEProbe 2.8  /  USBMUX"
#define TAG 0x43503238u
#define LAUNCHER L"IPBOTH.EXE"
#elif defined(RECORD27)
#define TEMP_EXE L"\\Temp\\IPRUN27.EXE"
#define CAP L"CEProbe 2.7  /  mDNS"
#define TAG 0x43503237u
#define LAUNCHER L"IPREC.EXE"
#elif defined(DNS26)
#define TEMP_EXE L"\\Temp\\IPRUN26.EXE"
#define CAP L"CEProbe 2.6  /  mDNS"
#define TAG 0x43503236u
#define LAUNCHER L"IPMDNS.EXE"
#elif defined(RETRY38)
#define TEMP_EXE L"\\Temp\\IPRUN38.EXE"
#define CAP L"CEProbe 3.8  /  mDNS"
#define TAG 0x43503338u
#define LAUNCHER L"IPRETRY.EXE"
#elif defined(ORDER34)
#define TEMP_EXE L"\\Temp\\IPRUN34.EXE"
#define CAP L"CEProbe 3.4  /  mDNS"
#define TAG 0x43503334u
#define LAUNCHER L"IPORDER.EXE"
#elif defined(SPLIT33)
#define TEMP_EXE L"\\Temp\\IPRUN33.EXE"
#define CAP L"CEProbe 3.3  /  mDNS"
#define TAG 0x43503333u
#define LAUNCHER L"IPSPLIT.EXE"
#elif defined(DETAIL32)
#define TEMP_EXE L"\\Temp\\IPRUN32.EXE"
#define CAP L"CEProbe 3.2  /  mDNS"
#define TAG 0x43503332u
#define LAUNCHER L"IPDETAIL.EXE"
#elif defined(DIRECT31)
#define TEMP_EXE L"\\Temp\\IPRUN31.EXE"
#define CAP L"CEProbe 3.1  /  mDNS"
#define TAG 0x43503331u
#define LAUNCHER L"IPDIRECT.EXE"
#elif defined(ASK30)
#define TEMP_EXE L"\\Temp\\IPRUN30.EXE"
#define CAP L"CEProbe 3.0  /  mDNS"
#define TAG 0x43503330u
#define LAUNCHER L"IPASK.EXE"
#elif defined(ND25)
#define TEMP_EXE L"\\Temp\\IPRUN25.EXE"
#define CAP L"CEProbe 2.5  /  IPv6 ND"
#define TAG 0x43503235u
#define LAUNCHER L"IPND.EXE"
#elif defined(NET634)
#if defined(NET636)
#define TEMP_EXE L"\\Temp\\IPRUN636.EXE"
#define CAP L"CEProbe 6.36 / USB 接口 5 网络接收"
#define TAG 0x4350365Bu
#define LAUNCHER L"IPNCM36.EXE"
#elif defined(NET635)
#define TEMP_EXE L"\\Temp\\IPRUN635.EXE"
#define CAP L"CEProbe 6.35 / USB 接口 5 网络接收"
#define TAG 0x4350365Au
#define LAUNCHER L"IPNCM35.EXE"
#else
#define TEMP_EXE L"\\Temp\\IPRUN634.EXE"
#define CAP L"CEProbe 6.34 / USB 接口 5 网络接收"
#define TAG 0x43503659u
#define LAUNCHER L"IPNCM34.EXE"
#endif
#elif defined(PASSIVE630)
#define TEMP_EXE L"\\Temp\\IPRUN630.EXE"
#define CAP L"CEProbe 6.30 / USB 接口 5 被动观察"
#define TAG 0x43503655u
#define LAUNCHER L"IPNCM30.EXE"
#elif defined(TRAFFIC24)
#define TEMP_EXE L"\\Temp\\IPRUN24.EXE"
#define CAP L"CEProbe 2.4  /  IPv6"
#define TAG 0x43503234u
#define LAUNCHER L"IPV6.EXE"
#elif defined(WAIT23)
#define TEMP_EXE L"\\Temp\\IPRUN23.EXE"
#define CAP L"CEProbe 2.3  /  NCM RX"
#define TAG 0x43503233u
#define LAUNCHER L"IPWAIT.EXE"
#elif defined(RX22)
#define TEMP_EXE L"\\Temp\\IPRUN22.EXE"
#define CAP L"CEProbe 2.2  /  NCM RX"
#define TAG 0x43503232u
#define LAUNCHER L"IPRX.EXE"
#elif defined(NTB21)
#define TEMP_EXE L"\\Temp\\IPRUN21.EXE"
#define CAP L"CEProbe 2.1  /  NCM"
#define TAG 0x43503231u
#define LAUNCHER L"IPNTB.EXE"
#elif defined(SWITCH20)
#define TEMP_EXE L"\\Temp\\IPRUN20.EXE"
#define CAP L"CEProbe 2.0  /  USB NCM"
#define TAG 0x43503230u
#define LAUNCHER L"IPNCM.EXE"
#elif defined(MODE19)
#define TEMP_EXE L"\\Temp\\IPRUN19.EXE"
#define CAP L"CEProbe 1.9  /  USB"
#define TAG 0x43503139u
#define LAUNCHER L"IPMODE.EXE"
#elif defined(TYPE18)
#define TEMP_EXE L"\\Temp\\IPRUN18.EXE"
#define CAP L"CEProbe 1.8  /  QueryType"
#define TAG 0x43503138u
#define LAUNCHER L"IPTYPE.EXE"
#elif defined(LINK17)
#define TEMP_EXE L"\\Temp\\IPRUN17.EXE"
#define CAP L"CEProbe 1.7  /  USBMUX"
#define TAG 0x43503137u
#define LAUNCHER L"IPLINK.EXE"
#elif defined(HELLO16)
#define TEMP_EXE L"\\Temp\\IPRUN16.EXE"
#define CAP L"CEProbe 1.6  /  USBMUX"
#define TAG 0x43503136u
#define LAUNCHER L"IPHELLO.EXE"
#elif defined(ROUTE15)
#define TEMP_EXE L"\\Temp\\IPRUN15.EXE"
#define CAP L"CEProbe 1.5  /  USB"
#define TAG 0x43503135u
#define LAUNCHER L"IPMUX.EXE"
#elif defined(MATCH14)
#define TEMP_EXE L"\\Temp\\IPRUN14.EXE"
#define CAP L"CEProbe 1.4  /  USB"
#define TAG 0x43503134u
#define LAUNCHER L"IPMATCH.EXE"
#elif defined(CFG13)
#define TEMP_EXE L"\\Temp\\IPRUN13.EXE"
#define CAP L"CEProbe 1.3  /  USB"
#define TAG 0x43503133u
#define LAUNCHER L"IPCFG.EXE"
#elif defined(LIVE12)
#define TEMP_EXE L"\\Temp\\IPRUN12.EXE"
#define CAP L"CEProbe 1.2  /  USB"
#define TAG 0x43503132u
#define LAUNCHER L"IPLIVE.EXE"
#else
#define TEMP_EXE L"\\Temp\\CPUSB10.EXE"
#define CAP L"CEProbe 1.0  /  USB"
#define TAG 0x43503130u
#define LAUNCHER L"VIDEO.EXE"
#endif
#define BAD 0xffffffffu
#include "../.build/drive_marker.h"
typedef struct {
    volatile U tag,pid,state;
#ifdef TYPE18
    volatile U removed,skipped;
#endif
#ifdef NEXT695
    volatile U wakeSeq;
#endif
} Gate;
static Gate *gate;
static U map,core;
static void *find(const C *name) { return core?GetProcAddressW(core,name):0; }
static int fail(const C *s) { MessageBoxW(0,s,CAP,0x40000); return 1; }
static int at(const C *file) {
    C path[260];
    U n=GetModuleFileNameW(0,path,260);
    if(!n || n>=260) return 0;
    for(U i=0;i<n;i++) {
        C c=path[i],d=file[i];
        if(!d) return 0;
        if(c>='a' && c<='z') c-=32;
        if(d>='a' && d<='z') d-=32;
        if(c!=d) return 0;
    }
    return !file[n];
}
static U matches(const C *file,const unsigned char *expected,U size) {
    U fd=CreateFileW(file,0x80000000,1,0,3,0x80,0);
    if(fd==BAD) return 0;
    unsigned char buf[512];
    U ok=1,n;
    while(size) {
        U take=size>sizeof(buf)?sizeof(buf):size;
        if(!ReadFile(fd,buf,take,&n,0) || n!=take) { ok=0; break; }
        for(U i=0;i<take;i++) if(buf[i]!=expected[i]) { ok=0; break; }
        if(!ok) break;
        size-=take; expected+=take;
    }
    if(ok && (!ReadFile(fd,buf,1,&n,0) || n)) ok=0;
    return CloseHandle(fd) && ok;
}
static int our_drive(void) {
    return matches(USB L"CP10.ID",drive_marker,sizeof(drive_marker));
}
static int connect(void) {
    map=CreateFileMappingW(BAD,0,4,0,sizeof(Gate),L"CEProbe10_launch_gate");
    if(map) gate=MapViewOfFile(map,2,0,0,sizeof(Gate));
    return gate!=0;
}
static void disconnect(void) {
    if(gate) { UnmapViewOfFile(gate); gate=0; }
    if(map) { CloseHandle(map); map=0; }
}
#ifdef LIVE12
#include "../driver/iphone/rules12.h"
#ifdef NEXT697
#include <observer697.h>
#define observer12 observer697
#ifdef USB_CHILD
#include <ceboot697.h>
#endif
#elif defined(NEXT696)
#include <observer696.h>
#define observer12 observer696
#ifdef USB_CHILD
#include <ceboot696.h>
#endif
#elif defined(NEXT695)
#include <observer695.h>
#define observer12 observer695
#elif defined(NEXT694)
#include <observer694.h>
#define observer12 observer694
#elif defined(NEXT693)
#include <observer693.h>
#define observer12 observer693
#elif defined(NEXT692)
#include <observer692.h>
#define observer12 observer692
#elif defined(NEXT691)
#include <observer691.h>
#define observer12 observer691
#elif defined(NEXT690)
#include <observer690.h>
#define observer12 observer690
#elif defined(NEXT689)
#include <observer689.h>
#define observer12 observer689
#elif defined(NEXT688)
#include <observer688.h>
#define observer12 observer688
#elif defined(NEXT687)
#include <observer687.h>
#define observer12 observer687
#elif defined(NEXT686)
#include <observer686.h>
#define observer12 observer686
#elif defined(NEXT685)
#include <observer685.h>
#define observer12 observer685
#elif defined(NEXT684)
#include <observer684.h>
#define observer12 observer684
#elif defined(NEXT683)
#include <observer683.h>
#define observer12 observer683
#elif defined(NEXT682)
#include <observer682.h>
#define observer12 observer682
#elif defined(NEXT681)
#include <observer681.h>
#define observer12 observer681
#elif defined(NEXT680)
#include <observer680.h>
#define observer12 observer680
#elif defined(NEXT679)
#include <observer679.h>
#define observer12 observer679
#elif defined(NEXT678)
#include <observer678.h>
#define observer12 observer678
#elif defined(NEXT677)
#include <observer677.h>
#define observer12 observer677
#elif defined(NEXT676)
#include <observer676.h>
#define observer12 observer676
#elif defined(NEXT675)
#include <observer675.h>
#define observer12 observer675
#elif defined(NEXT674)
#include <observer674.h>
#define observer12 observer674
#elif defined(NEXT673)
#include <observer673.h>
#define observer12 observer673
#elif defined(NEXT672)
#include <observer672.h>
#define observer12 observer672
#elif defined(NEXT671)
#include <observer671.h>
#define observer12 observer671
#elif defined(NEXT670)
#include <observer670.h>
#define observer12 observer670
#elif defined(NEXT669)
#include <observer669.h>
#define observer12 observer669
#elif defined(NEXT668)
#include <observer668.h>
#define observer12 observer668
#elif defined(NEXT667)
#include <observer667.h>
#define observer12 observer667
#elif defined(NEXT666)
#include <observer666.h>
#define observer12 observer666
#elif defined(NEXT665)
#include <observer665.h>
#define observer12 observer665
#elif defined(NEXT664)
#include <observer664.h>
#define observer12 observer664
#elif defined(NEXT663)
#include <observer663.h>
#define observer12 observer663
#elif defined(NEXT662)
#include <observer662.h>
#define observer12 observer662
#elif defined(NEXT661)
#include <observer661.h>
#define observer12 observer661
#elif defined(NEXT660)
#include <observer660.h>
#define observer12 observer660
#elif defined(NEXT659)
#include <observer659.h>
#define observer12 observer659
#elif defined(NEXT658)
#include <observer658.h>
#define observer12 observer658
#elif defined(NEXT657)
#include <observer657.h>
#define observer12 observer657
#elif defined(NEXT656)
#include <observer656.h>
#define observer12 observer656
#elif defined(NEXT655)
#include <observer655.h>
#define observer12 observer655
#elif defined(NEXT654)
#include <observer654.h>
#define observer12 observer654
#elif defined(NEXT653)
#include <observer653.h>
#define observer12 observer653
#elif defined(NEXT652)
#include <observer652.h>
#define observer12 observer652
#elif defined(NEXT651)
#include "../.build/observer651.h"
#define observer12 observer651
#elif defined(NEXT650)
#include "../.build/observer650.h"
#define observer12 observer650
#elif defined(NEXT649)
#include "../.build/observer649.h"
#define observer12 observer649
#elif defined(NEXT648)
#include "../.build/observer648.h"
#define observer12 observer648
#elif defined(NEXT647)
#include "../.build/observer647.h"
#define observer12 observer647
#elif defined(NEXT646)
#include "../.build/observer646.h"
#define observer12 observer646
#elif defined(NEXT645)
#include "../.build/observer645.h"
#define observer12 observer645
#elif defined(NEXT644)
#include "../.build/observer644.h"
#define observer12 observer644
#elif defined(NEXT643)
#include "../.build/observer643.h"
#define observer12 observer643
#elif defined(NEXT642)
#include "../.build/observer642.h"
#define observer12 observer642
#elif defined(NEXT641)
#include "../.build/observer641.h"
#define observer12 observer641
#elif defined(NEXT640)
#include "../.build/observer640.h"
#define observer12 observer640
#elif defined(NEXT637)
#include "../.build/observer637.h"
#define observer12 observer637
#elif defined(NEXT629)
#include "../.build/observer629.h"
#define observer12 observer629
#elif defined(NEXT628)
#include "../.build/observer628.h"
#define observer12 observer628
#elif defined(NEXT627)
#include "../.build/observer627.h"
#define observer12 observer627
#elif defined(NEXT626)
#include "../.build/observer626.h"
#define observer12 observer626
#elif defined(NEXT625)
#include "../.build/observer625.h"
#define observer12 observer625
#elif defined(NEXT624)
#include "../.build/observer624.h"
#define observer12 observer624
#elif defined(NEXT623)
#include "../.build/observer623.h"
#define observer12 observer623
#elif defined(NEXT622)
#include "../.build/observer622.h"
#define observer12 observer622
#elif defined(NEXT621)
#include "../.build/observer621.h"
#define observer12 observer621
#elif defined(NEXT620)
#include "../.build/observer620.h"
#define observer12 observer620
#elif defined(NEXT619)
#include "../.build/observer619.h"
#define observer12 observer619
#elif defined(NEXT618)
#include "../.build/observer618.h"
#define observer12 observer618
#elif defined(NEXT617)
#include "../.build/observer617.h"
#define observer12 observer617
#elif defined(NEXT616)
#include "../.build/observer616.h"
#define observer12 observer616
#elif defined(NEXT615)
#include "../.build/observer615.h"
#define observer12 observer615
#elif defined(NEXT614)
#include "../.build/observer614.h"
#define observer12 observer614
#elif defined(NEXT613)
#include "../.build/observer613.h"
#define observer12 observer613
#elif defined(NEXT612)
#include "../.build/observer612.h"
#define observer12 observer612
#elif defined(NEXT611)
#include "../.build/observer611.h"
#define observer12 observer611
#elif defined(NEXT610)
#include "../.build/observer610.h"
#define observer12 observer610
#elif defined(NEXT69)
#include "../.build/observer69.h"
#define observer12 observer69
#elif defined(NEXT68)
#include "../.build/observer68.h"
#define observer12 observer68
#elif defined(NEXT67)
#include "../.build/observer67.h"
#define observer12 observer67
#elif defined(NEXT66)
#include "../.build/observer66.h"
#define observer12 observer66
#elif defined(NEXT65)
#include "../.build/observer65.h"
#define observer12 observer65
#elif defined(NEXT64)
#include "../.build/observer64.h"
#define observer12 observer64
#elif defined(NEXT63)
#include "../.build/observer63.h"
#define observer12 observer63
#elif defined(NEXT62)
#include "../.build/observer62.h"
#define observer12 observer62
#elif defined(NEXT61)
#include "../.build/observer61.h"
#define observer12 observer61
#elif defined(NEXT60)
#include "../.build/observer60.h"
#define observer12 observer60
#elif defined(V1AUTH59)
#include "../.build/observer59.h"
#define observer12 observer59
#elif defined(V158)
#include "../.build/observer58.h"
#define observer12 observer58
#elif defined(POWER57)
#include "../.build/observer57.h"
#define observer12 observer57
#elif defined(CAPS56)
#include "../.build/observer56.h"
#define observer12 observer56
#elif defined(MFI55)
#include "../.build/observer55.h"
#define observer12 observer55
#elif defined(POST54)
#include "../.build/observer54.h"
#define observer12 observer54
#elif defined(INIT53)
#include "../.build/observer53.h"
#define observer12 observer53
#elif defined(DESC52)
#include "../.build/observer52.h"
#define observer12 observer52
#elif defined(IDENT51)
#include "../.build/observer51.h"
#define observer12 observer51
#elif defined(CSM50)
#include "../.build/observer50.h"
#define observer12 observer50
#elif defined(ISYN49)
#include "../.build/observer49.h"
#define observer12 observer49
#elif defined(KTLS48)
#include "../.build/observer48.h"
#define observer12 observer48
#elif defined(KIT47)
#include "../.build/observer47.h"
#define observer12 observer47
#elif defined(PAIR46)
#include "../.build/observer46.h"
#define observer12 observer46
#elif defined(PUBLIC40)
#include "../.build/observer40.h"
#define observer12 observer40
#elif defined(FLOW44)
#include "../.build/observer44.h"
#define observer12 observer44
#elif defined(CONTROL39)
#include "../.build/observer39.h"
#define observer12 observer39
#elif defined(COEX29)
#include "../.build/observer29.h"
#define observer12 observer29
#elif defined(COMBO28)
#include "../.build/observer28.h"
#define observer12 observer28
#elif defined(RECORD27)
#include "../.build/observer27.h"
#define observer12 observer27
#elif defined(DNS26)
#include "../.build/observer26.h"
#define observer12 observer26
#elif defined(RETRY38)
#include "../.build/observer38.h"
#define observer12 observer38
#elif defined(ORDER34)
#include "../.build/observer34.h"
#define observer12 observer34
#elif defined(SPLIT33)
#include "../.build/observer33.h"
#define observer12 observer33
#elif defined(DETAIL32)
#include "../.build/observer32.h"
#define observer12 observer32
#elif defined(DIRECT31)
#include "../.build/observer31.h"
#define observer12 observer31
#elif defined(ASK30)
#include "../.build/observer30.h"
#define observer12 observer30
#elif defined(ND25)
#include "../.build/observer25.h"
#define observer12 observer25
#elif defined(NET634)
#if defined(NET636)
#include "../.build/observer636.h"
#define observer12 observer636
#elif defined(NET635)
#include "../.build/observer635.h"
#define observer12 observer635
#else
#include "../.build/observer634.h"
#define observer12 observer634
#endif
#elif defined(PASSIVE630)
#include "../.build/observer630.h"
#define observer12 observer630
#elif defined(TRAFFIC24)
#include "../.build/observer24.h"
#define observer12 observer24
#elif defined(WAIT23)
#include "../.build/observer23.h"
#define observer12 observer23
#elif defined(RX22)
#include "../.build/observer22.h"
#define observer12 observer22
#elif defined(NTB21)
#include "../.build/observer21.h"
#define observer12 observer21
#elif defined(SWITCH20)
#include "../.build/observer20.h"
#define observer12 observer20
#elif defined(MODE19)
#include "../.build/observer19.h"
#define observer12 observer19
#elif defined(TYPE18)
#include "../.build/observer18.h"
#define observer12 observer18
#elif defined(LINK17)
#include "../.build/observer17.h"
#define observer12 observer17
#elif defined(HELLO16)
#include "../.build/observer16.h"
#define observer12 observer16
#elif defined(ROUTE15)
#include "../.build/observer15.h"
#define observer12 observer15
#elif defined(MATCH14)
#include "../.build/observer14.h"
#define observer12 observer14
#elif defined(CFG13)
#include "../.build/observer13.h"
#define observer12 observer13
#else
#include "../.build/observer12.h"
#endif
#endif
#ifndef USB_CHILD
#ifdef LIVE12
#ifdef NEXT697
#include <sd_helper697.h>
#define helper12 helper697
#elif defined(NEXT696)
#include <sd_helper696.h>
#define helper12 helper696
#elif defined(NEXT695)
#include <sd_helper695.h>
#define helper12 helper695
#elif defined(NEXT694)
#include <sd_helper694.h>
#define helper12 helper694
#elif defined(NEXT693)
#include <sd_helper693.h>
#define helper12 helper693
#elif defined(NEXT692)
#include <sd_helper692.h>
#define helper12 helper692
#elif defined(NEXT691)
#include <sd_helper691.h>
#define helper12 helper691
#elif defined(NEXT690)
#include <sd_helper690.h>
#define helper12 helper690
#elif defined(NEXT689)
#include <sd_helper689.h>
#define helper12 helper689
#elif defined(NEXT688)
#include <sd_helper688.h>
#define helper12 helper688
#elif defined(NEXT687)
#include <sd_helper687.h>
#define helper12 helper687
#elif defined(NEXT686)
#include <sd_helper686.h>
#define helper12 helper686
#elif defined(NEXT685)
#include <sd_helper685.h>
#define helper12 helper685
#elif defined(NEXT684)
#include <sd_helper684.h>
#define helper12 helper684
#elif defined(NEXT683)
#include <sd_helper683.h>
#define helper12 helper683
#elif defined(NEXT682)
#include <sd_helper682.h>
#define helper12 helper682
#elif defined(NEXT681)
#include <sd_helper681.h>
#define helper12 helper681
#elif defined(NEXT680)
#include <sd_helper680.h>
#define helper12 helper680
#elif defined(NEXT679)
#include <sd_helper679.h>
#define helper12 helper679
#elif defined(NEXT678)
#include <sd_helper678.h>
#define helper12 helper678
#elif defined(NEXT677)
#include <sd_helper677.h>
#define helper12 helper677
#elif defined(NEXT676)
#include <sd_helper676.h>
#define helper12 helper676
#elif defined(NEXT675)
#include <sd_helper675.h>
#define helper12 helper675
#elif defined(NEXT674)
#include <sd_helper674.h>
#define helper12 helper674
#elif defined(NEXT673)
#include <sd_helper673.h>
#define helper12 helper673
#elif defined(NEXT672)
#include <sd_helper672.h>
#define helper12 helper672
#elif defined(NEXT671)
#include <sd_helper671.h>
#define helper12 helper671
#elif defined(NEXT670)
#include <sd_helper670.h>
#define helper12 helper670
#elif defined(NEXT669)
#include <sd_helper669.h>
#define helper12 helper669
#elif defined(NEXT668)
#include <sd_helper668.h>
#define helper12 helper668
#elif defined(NEXT667)
#include <sd_helper667.h>
#define helper12 helper667
#elif defined(NEXT666)
#include <sd_helper666.h>
#define helper12 helper666
#elif defined(NEXT665)
#include <sd_helper665.h>
#define helper12 helper665
#elif defined(NEXT664)
#include <sd_helper664.h>
#define helper12 helper664
#elif defined(NEXT663)
#include <sd_helper663.h>
#define helper12 helper663
#elif defined(NEXT662)
#include <sd_helper662.h>
#define helper12 helper662
#elif defined(NEXT661)
#include <sd_helper661.h>
#define helper12 helper661
#elif defined(NEXT660)
#include <sd_helper660.h>
#define helper12 helper660
#elif defined(NEXT659)
#include <sd_helper659.h>
#define helper12 helper659
#elif defined(NEXT658)
#include <sd_helper658.h>
#define helper12 helper658
#elif defined(NEXT657)
#include <sd_helper657.h>
#define helper12 helper657
#elif defined(NEXT656)
#include <sd_helper656.h>
#define helper12 helper656
#elif defined(NEXT655)
#include <sd_helper655.h>
#define helper12 helper655
#elif defined(NEXT654)
#include <sd_helper654.h>
#define helper12 helper654
#elif defined(NEXT653)
#include <sd_helper653.h>
#define helper12 helper653
#elif defined(NEXT652)
#include <sd_helper652.h>
#define helper12 helper652
#elif defined(NEXT651)
#ifdef SD651
#include <sd_helper651.h>
#else
#include "../.build/helper651.h"
#endif
#define helper12 helper651
#elif defined(NEXT650)
#ifdef SD650
#include <sd_helper650.h>
#else
#include "../.build/helper650.h"
#endif
#define helper12 helper650
#elif defined(NEXT649)
#ifdef SD649
#include <sd_helper649.h>
#else
#include "../.build/helper649.h"
#endif
#define helper12 helper649
#elif defined(NEXT648)
#ifdef SD648
#include <sd_helper648.h>
#else
#include "../.build/helper648.h"
#endif
#define helper12 helper648
#elif defined(NEXT647)
#ifdef SD647
#include <sd_helper647.h>
#else
#include "../.build/helper647.h"
#endif
#define helper12 helper647
#elif defined(NEXT646)
#ifdef SD646
#include <sd_helper646.h>
#else
#include "../.build/helper646.h"
#endif
#define helper12 helper646
#elif defined(NEXT645)
#ifdef SD645
#include <sd_helper645.h>
#else
#include "../.build/helper645.h"
#endif
#define helper12 helper645
#elif defined(NEXT644)
#ifdef SD644
#include <sd_helper644.h>
#else
#include "../.build/helper644.h"
#endif
#define helper12 helper644
#elif defined(NEXT643)
#ifdef SD643
#include <sd_helper643.h>
#else
#include "../.build/helper643.h"
#endif
#define helper12 helper643
#elif defined(NEXT642)
#ifdef SD642
#include <sd_helper642.h>
#else
#include "../.build/helper642.h"
#endif
#define helper12 helper642
#elif defined(NEXT641)
#ifdef SD641
#include <sd_helper641.h>
#else
#include "../.build/helper641.h"
#endif
#define helper12 helper641
#elif defined(NEXT640)
#ifdef SD640
#include <sd_helper640.h>
#else
#include "../.build/helper640.h"
#endif
#define helper12 helper640
#elif defined(NEXT637)
#if defined(SD639) || defined(SD640) || defined(SD641)
#include <sd_helper639.h>
#else
#include "../.build/helper637.h"
#endif
#define helper12 helper637
#elif defined(NEXT629)
#include "../.build/helper629.h"
#define helper12 helper629
#elif defined(NEXT628)
#include "../.build/helper628.h"
#define helper12 helper628
#elif defined(NEXT627)
#include "../.build/helper627.h"
#define helper12 helper627
#elif defined(NEXT626)
#include "../.build/helper626.h"
#define helper12 helper626
#elif defined(NEXT625)
#include "../.build/helper625.h"
#define helper12 helper625
#elif defined(NEXT624)
#include "../.build/helper624.h"
#define helper12 helper624
#elif defined(NEXT623)
#include "../.build/helper623.h"
#define helper12 helper623
#elif defined(NEXT622)
#include "../.build/helper622.h"
#define helper12 helper622
#elif defined(NEXT621)
#include "../.build/helper621.h"
#define helper12 helper621
#elif defined(NEXT620)
#include "../.build/helper620.h"
#define helper12 helper620
#elif defined(NEXT619)
#include "../.build/helper619.h"
#define helper12 helper619
#elif defined(NEXT618)
#include "../.build/helper618.h"
#define helper12 helper618
#elif defined(NEXT617)
#include "../.build/helper617.h"
#define helper12 helper617
#elif defined(NEXT616)
#include "../.build/helper616.h"
#define helper12 helper616
#elif defined(NEXT615)
#include "../.build/helper615.h"
#define helper12 helper615
#elif defined(NEXT614)
#include "../.build/helper614.h"
#define helper12 helper614
#elif defined(NEXT613)
#include "../.build/helper613.h"
#define helper12 helper613
#elif defined(NEXT612)
#include "../.build/helper612.h"
#define helper12 helper612
#elif defined(NEXT611)
#include "../.build/helper611.h"
#define helper12 helper611
#elif defined(NEXT610)
#include "../.build/helper610.h"
#define helper12 helper610
#elif defined(NEXT69)
#include "../.build/helper69.h"
#define helper12 helper69
#elif defined(NEXT68)
#include "../.build/helper68.h"
#define helper12 helper68
#elif defined(NEXT67)
#include "../.build/helper67.h"
#define helper12 helper67
#elif defined(NEXT66)
#include "../.build/helper66.h"
#define helper12 helper66
#elif defined(NEXT65)
#include "../.build/helper65.h"
#define helper12 helper65
#elif defined(NEXT64)
#include "../.build/helper64.h"
#define helper12 helper64
#elif defined(NEXT63)
#include "../.build/helper63.h"
#define helper12 helper63
#elif defined(NEXT62)
#include "../.build/helper62.h"
#define helper12 helper62
#elif defined(NEXT61)
#include "../.build/helper61.h"
#define helper12 helper61
#elif defined(NEXT60)
#include "../.build/helper60.h"
#define helper12 helper60
#elif defined(V1AUTH59)
#include "../.build/helper59.h"
#define helper12 helper59
#elif defined(V158)
#include "../.build/helper58.h"
#define helper12 helper58
#elif defined(POWER57)
#include "../.build/helper57.h"
#define helper12 helper57
#elif defined(CAPS56)
#include "../.build/helper56.h"
#define helper12 helper56
#elif defined(MFI55)
#include "../.build/helper55.h"
#define helper12 helper55
#elif defined(POST54)
#include "../.build/helper54.h"
#define helper12 helper54
#elif defined(INIT53)
#include "../.build/helper53.h"
#define helper12 helper53
#elif defined(DESC52)
#include "../.build/helper52.h"
#define helper12 helper52
#elif defined(IDENT51)
#include "../.build/helper51.h"
#define helper12 helper51
#elif defined(CSM50)
#include "../.build/helper50.h"
#define helper12 helper50
#elif defined(ISYN49)
#include "../.build/helper49.h"
#define helper12 helper49
#elif defined(KTLS48)
#include "../.build/helper48.h"
#define helper12 helper48
#elif defined(KIT47)
#include "../.build/helper47.h"
#define helper12 helper47
#elif defined(PAIR46)
#include "../.build/helper46.h"
#define helper12 helper46
#elif defined(PUBLIC40)
#include "../.build/helper40.h"
#define helper12 helper40
#elif defined(FLOW44)
#include "../.build/helper44.h"
#define helper12 helper44
#elif defined(CONTROL39)
#include "../.build/helper39.h"
#define helper12 helper39
#elif defined(COEX29)
#include "../.build/helper29.h"
#define helper12 helper29
#elif defined(COMBO28)
#include "../.build/helper28.h"
#define helper12 helper28
#elif defined(RECORD27)
#include "../.build/helper27.h"
#define helper12 helper27
#elif defined(DNS26)
#include "../.build/helper26.h"
#define helper12 helper26
#elif defined(RETRY38)
#include "../.build/helper38.h"
#define helper12 helper38
#elif defined(ORDER34)
#include "../.build/helper34.h"
#define helper12 helper34
#elif defined(SPLIT33)
#include "../.build/helper33.h"
#define helper12 helper33
#elif defined(DETAIL32)
#include "../.build/helper32.h"
#define helper12 helper32
#elif defined(DIRECT31)
#include "../.build/helper31.h"
#define helper12 helper31
#elif defined(ASK30)
#include "../.build/helper30.h"
#define helper12 helper30
#elif defined(ND25)
#include "../.build/helper25.h"
#define helper12 helper25
#elif defined(NET634)
#if defined(NET636)
#include "../.build/helper636.h"
#define helper12 helper636
#elif defined(NET635)
#include "../.build/helper635.h"
#define helper12 helper635
#else
#include "../.build/helper634.h"
#define helper12 helper634
#endif
#elif defined(PASSIVE630)
#include "../.build/helper630.h"
#define helper12 helper630
#elif defined(TRAFFIC24)
#include "../.build/helper24.h"
#define helper12 helper24
#elif defined(WAIT23)
#include "../.build/helper23.h"
#define helper12 helper23
#elif defined(RX22)
#include "../.build/helper22.h"
#define helper12 helper22
#elif defined(NTB21)
#include "../.build/helper21.h"
#define helper12 helper21
#elif defined(SWITCH20)
#include "../.build/helper20.h"
#define helper12 helper20
#elif defined(MODE19)
#include "../.build/helper19.h"
#define helper12 helper19
#elif defined(TYPE18)
#include "../.build/helper18.h"
#define helper12 helper18
#elif defined(LINK17)
#include "../.build/helper17.h"
#define helper12 helper17
#elif defined(HELLO16)
#include "../.build/helper16.h"
#define helper12 helper16
#elif defined(ROUTE15)
#include "../.build/helper15.h"
#define helper12 helper15
#elif defined(MATCH14)
#include "../.build/helper14.h"
#define helper12 helper14
#elif defined(CFG13)
#include "../.build/helper13.h"
#define helper12 helper13
#else
#include "../.build/helper12.h"
#endif
#include "../driver/iphone/stage12.h"
#else
#include "../.build/temp_image.h"
#endif
typedef struct { U process,thread,pid,tid; } Process;
extern U CreateProcessW(const C*,C*,void*,void*,U,U,void*,C*,void*,Process*);
extern U CreateWindowExW(U,const C*,const C*,U,int,int,int,int,U,U,U,void*); 
extern U DestroyWindow(U);
static U process_id(void) {
    U (*current)(void)=find(L"GetCurrentProcessId");
    if(current) return current();
    U (*from_window)(U,U*)=find(L"GetWindowThreadProcessId");
    if(!from_window) return 0;
    U pid=0,h=CreateWindowExW(0,L"STATIC",L"",0x80000000,0,0,1,1,0,0,GetModuleHandleW(0),0);
    if(h) { from_window(h,&pid); DestroyWindow(h); }
    return pid;
}
#ifndef LIVE12
static int prepare(void) {
#ifdef NEXT695
    /* 6.95 silent standby staging: reuse matching temp EXE or overwrite cleanly with zero modal popups. */
    if(matches(TEMP_EXE,temp_image,sizeof(temp_image))) return 2;
    {
        U (*remove)(const C*)=find(L"DeleteFileW");
        if(remove) (void)remove(TEMP_EXE);
    }
    U f=CreateFileW(TEMP_EXE,0x40000000,0,0,2,0x80,0);
    if(f==BAD) return fail(L"无法写入临时程序，请检查内存空间。");
    U n=0,ok=WriteFile(f,temp_image,sizeof(temp_image),&n,0) && n==sizeof(temp_image);
    if(!CloseHandle(f) || !ok || !matches(TEMP_EXE,temp_image,sizeof(temp_image)))
        return fail(L"临时程序校验失败。请勿拔盘。");
    return 2;
#else
    // A matching previous deployment can be reused or explicitly removed.
    if(matches(TEMP_EXE,temp_image,sizeof(temp_image))) {
        U answer=MessageBoxW(0,L"发现同版临时程序。\r\n是 = 再次测试\r\n否 = 仅清理临时程序\r\n取消 = 退出",CAP,0x40003);
        if(answer==7) {
            U (*remove)(const C*)=find(L"DeleteFileW");
            if(!remove || !matches(TEMP_EXE,temp_image,sizeof(temp_image)) || !remove(TEMP_EXE))
                return fail(L"未清理。文件正在使用或无法确认。");
            MessageBoxW(0,L"临时程序已清理。",CAP,0x40000);
            return 0;
        }
        return answer==6?2:0;
    }
    if(MessageBoxW(0,L"请先停车并退出音乐和电影。\r\n将在车机临时目录新建一个检测程序。\r\n点确定后，请等待换盘提示。现在不要拔盘。",CAP,0x40001)!=1) return 0;
    U f=CreateFileW(TEMP_EXE,0x40000000,0,0,1,0x80,0);
    if(f==BAD) return fail(L"无法新建临时文件，未覆盖旧文件。\r\n请勿拔盘，退出本次测试。");
    U n=0,ok=WriteFile(f,temp_image,sizeof(temp_image),&n,0) && n==sizeof(temp_image);
    if(!CloseHandle(f) || !ok || !matches(TEMP_EXE,temp_image,sizeof(temp_image)))
        return fail(L"临时程序校验失败。请勿拔盘。");
    return 2;
#endif
}
#endif
static int launch(void) {
    U pid=process_id();
    if(!pid) return fail(L"无法取得启动器编号。请勿拔盘。");
#ifdef NEXT695
    if(!connect()) return fail(L"交接通道不可用。请勿拔盘。");
    if(gate->tag==TAG && gate->state==3u) {
        gate->wakeSeq++;
        return 0;
    }
    if(gate->tag) return fail(L"其他版本正在运行，请先退出或重启车机。");
#else
    if(!connect() || gate->tag) return fail(L"交接通道不可用或正在检测。请勿拔盘。");
#endif
    gate->tag=TAG; gate->pid=pid; gate->state=1;
    int ready=prepare();
    if(ready!=2) return ready;
    Process child;
    if(!CreateProcessW(TEMP_EXE,0,0,0,0,0,0,0,0,&child))
        return fail(L"临时程序无法启动。请勿拔盘。");
    if(child.thread) CloseHandle(child.thread);
    for(U i=0;i<160 && gate->state==1;i++)
        if(WaitForSingleObject(child.process,50)!=258) break;
    CloseHandle(child.process);
    if(gate->state!=2) {
        gate->state=0;
        return fail(L"临时程序未确认交接。请勿拔盘。");
    }
    gate->state=3;
    return 0;
}
int entry(void) {
#if defined(SD639) || defined(SD640) || defined(SD641) || defined(SD642) || defined(SD643) || defined(SD644) || defined(SD645) || defined(SD646) || defined(SD647) || defined(SD648) || defined(SD649) || defined(SD650) || defined(SD651) || defined(SD652)
    if(!at(USB LAUNCHER) || !our_drive()) return fail(L"请从测试 SD 卡的 CEProbe 目录运行并检查 CP10.ID。");
#else
    if(!at(USB LAUNCHER) || !our_drive()) return fail(L"请使用原测试 U 盘。请勿拔盘。");
#endif
    core=GetModuleHandleW(L"coredll.dll");
    int status=launch();
    disconnect();
    return status;
}
#else
#define VIDEO
#ifdef NEXT666
/* Only the helper owns this static UTF-16 report. Keep room for every
   bounded trace record plus the original counters and cleanup/footer. */
#define LIMIT 40960
#else
#define LIMIT 16384
#endif
static C report[LIMIT];
static U len;
static void put(C c) { if(len<LIMIT-1) report[len++]=c; }
static void add(const C *s) { while(*s) put(*s++); }
static void field(const C *s,U n) {
    add(s);
    static const U units[]={1000000000,100000000,10000000,1000000,100000,10000,1000,100,10,1};
    U shown=0;
    for(U i=0;i<10;i++) {
        C c='0';
        while(n>=units[i]) { n-=units[i]; c++; }
        if(shown || c!='0' || i==9) { put(c); shown=1; }
    }
}
#include "ui.h"
static int detached(void) {
    if(!connect() || gate->tag!=TAG || gate->state!=1 || !gate->pid) return 0;
    U (*open)(U,U,U)=find(L"OpenProcess");
    U parent=open?open(0x100000,0,gate->pid):0;
    if(!parent && open) parent=open(0,0,gate->pid);
    if(!parent) { gate->state=4; return 0; }
    U ok=0;
    if(WaitForSingleObject(parent,0)==258) {
        gate->state=2;
        ok=WaitForSingleObject(parent,10000)==0 && gate->state==3;
    }
    CloseHandle(parent);
    return ok;
}
int entry(void) {
    core=GetModuleHandleW(L"coredll.dll");
    if(!at(TEMP_EXE) || !detached()) {
        disconnect();
        return fail(L"无法确认启动器已退出，请勿拔盘。");
    }
    // Hold the gate until exit, preventing relaunch during a swap.
    if(!our_drive() || !initial_scan()) {
        disconnect();
#if defined(SD639) || defined(SD640) || defined(SD641) || defined(SD642) || defined(SD643) || defined(SD644) || defined(SD645) || defined(SD646) || defined(SD647) || defined(SD648) || defined(SD649) || defined(SD650) || defined(SD651) || defined(SD652)
        return fail(L"请检查测试 SD 卡、临时规则及 USB 空闲状态。请勿拔卡。");
#else
        return fail(L"U 盘或设备基线检查失败，请勿拔盘。");
#endif
    }
    run_ui();
    disconnect();
    if(problem) return fail(problem);
    return 0;
}
#endif
