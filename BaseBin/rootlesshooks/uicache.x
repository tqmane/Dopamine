#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <substrate.h>

static BOOL (*orig_registerApplicationDictionary)(id self, SEL _cmd, NSDictionary *dict);

static BOOL hook_registerApplicationDictionary(id self, SEL _cmd, NSDictionary *dict)
{
	SEL selector = NSSelectorFromString(@"registerContainerizedApplicationWithInfoDictionaries:operationUUID:requestContext:saveObserver:registrationError:");
	if (dict && [self respondsToSelector:selector]) {
		NSError *error = nil;
		@try {
			id result = ((id (*)(id, SEL, NSArray *, NSUUID *, id, id, NSError **))objc_msgSend)(
				self, selector, @[dict], [NSUUID UUID], nil, nil, &error);
			if (result) return YES;
			NSLog(@"[rootlesshooks] registration of %@ failed: %@", dict[@"Path"], error);
			return NO;
		} @catch (NSException *exception) {
			NSLog(@"[rootlesshooks] registration of %@ threw %@: %@", dict[@"Path"], exception.name, exception.reason);
			return NO;
		}
	}
	return orig_registerApplicationDictionary ? orig_registerApplicationDictionary(self, _cmd, dict) : NO;
}

void uicacheInit(void)
{
	Class cls = objc_getClass("LSApplicationWorkspace");
	SEL newSelector = NSSelectorFromString(@"registerContainerizedApplicationWithInfoDictionaries:operationUUID:requestContext:saveObserver:registrationError:");
	if (!cls) return;
	Method newMethod = class_getInstanceMethod(cls, newSelector);
	if (!newMethod) return;
	Method oldMethod = class_getInstanceMethod(cls, @selector(registerApplicationDictionary:));
	if (!oldMethod) return;
	orig_registerApplicationDictionary = (BOOL (*)(id, SEL, NSDictionary *))method_setImplementation(oldMethod, (IMP)hook_registerApplicationDictionary);
}
