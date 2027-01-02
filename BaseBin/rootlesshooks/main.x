#import <Foundation/Foundation.h>
#import <mach-o/dyld.h>
#include <string.h>

static const char *getProcessName(void)
{
	static char executablePathC[PATH_MAX];
	uint32_t executablePathCSize = sizeof(executablePathC);
	if (_NSGetExecutablePath(executablePathC, &executablePathCSize) != 0) return "";
	const char *base = strrchr(executablePathC, '/');
	return base ? base + 1 : executablePathC;
}

%ctor
{
	const char *processName = getProcessName();
	if (!strcmp(processName, "cfprefsd")) {
		extern void cfprefsdInit(void);
		cfprefsdInit();
	}
	else if (!strcmp(processName, "SpringBoard")) {
		extern void springboardInit(void);
		springboardInit();
	}
	else if (!strcmp(processName, "lsd")) {
		extern void lsdInit(void);
		lsdInit();
	}
	extern void uicacheInit(void);
	uicacheInit();
}