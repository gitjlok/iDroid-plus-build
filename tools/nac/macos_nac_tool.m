/*
 * SPDX-License-Identifier: MPL-2.0
 *
 * macos_nac_tool.m -- offline macOS GUI for signing the data collected by iDroid's
 * manual NAC exchange.  It is derived from the protocol/ideas in
 * nx789j-hakios-ios26 scripts/apns/macos_nac_relay.m (MPL-2.0) but never opens
 * a network socket itself: the user moves the base64 data and signature by the
 * clipboard.  The tool does not read or use any Apple ID credentials; the
 * system AAAbsintheSigner may perform its own Apple service work.
 *
 * Build (on a Mac):
 *   tools/nac/build_macos_nac_tool.sh
 *
 * The signer is loaded dynamically from AppleAccount.framework and is the
 * Mac's AAAbsintheSigner.  The data shown on screen is masked; the buttons
 * copy the complete value to the pasteboard.
 */
#import <Cocoa/Cocoa.h>
#import <Foundation/Foundation.h>
#import <Security/Security.h>

#include <dlfcn.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <stdint.h>
#include <dispatch/dispatch.h>

static id
load_absinthe_signer(void)
{
	static id signer = nil;
	static dispatch_once_t once;
	dispatch_once(&once, ^{
		static const char *paths[] = {
			"/System/Library/PrivateFrameworks/AppleAccount.framework/AppleAccount",
			"/System/Library/PrivateFrameworks/AppleAccount.framework/Versions/A/AppleAccount",
		};
		for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
			if (dlopen(paths[i], RTLD_NOW | RTLD_GLOBAL) != NULL) {
				break;
			}
		}
		Class cls = NSClassFromString(@"AAAbsintheSigner");
		if (cls == Nil) {
			return;
		}
		SEL sharedSel = sel_registerName("sharedSigner");
		if ([cls respondsToSelector:sharedSel]) {
			id (*msgSendShared)(Class, SEL) = (id (*)(Class, SEL))objc_msgSend;
			signer = msgSendShared(cls, sharedSel);
		}
		if (signer == nil) {
			signer = [[cls alloc] init];
		}
	});
	return signer;
}

static NSData *
perform_nac_sign(id signer, NSData *body, NSError **errOut)
{
	if (errOut != NULL) {
		*errOut = nil;
	}
	if (signer == nil || body == nil || body.length == 0u || body.length > 1048576u) {
		if (errOut != NULL) {
			*errOut = [NSError errorWithDomain:@"dev.idroid.nac.tool" code:-1 userInfo:nil];
		}
		return nil;
	}
	SEL signSel = sel_registerName("signatureForData:completion:");
	if (![signer respondsToSelector:signSel]) {
		if (errOut != NULL) {
			*errOut = [NSError errorWithDomain:@"dev.idroid.nac.tool" code:-2 userInfo:nil];
		}
		return nil;
	}
	dispatch_semaphore_t sem = dispatch_semaphore_create(0);
	__block NSData *outSig = nil;
	__block NSError *outErr = nil;
	void (^completion)(NSData *, NSError *) = ^(NSData *sig, NSError *err) {
		if ([sig isKindOfClass:[NSData class]]) {
			outSig = [sig copy];
		}
		if ([err isKindOfClass:[NSError class]]) {
			outErr = [err copy];
		}
		dispatch_semaphore_signal(sem);
	};
	void (*msgSendSign)(id, SEL, NSData *, void (^)(NSData *, NSError *)) =
	    (void (*)(id, SEL, NSData *, void (^)(NSData *, NSError *)))objc_msgSend;
	msgSendSign(signer, signSel, body, completion);
	if (dispatch_semaphore_wait(sem,
	        dispatch_time(DISPATCH_TIME_NOW, 20LL * NSEC_PER_SEC)) != 0) {
		if (errOut != NULL) {
			*errOut = [NSError errorWithDomain:@"dev.idroid.nac.tool" code:-3 userInfo:nil];
		}
		return nil;
	}
	if (errOut != NULL) {
		*errOut = outErr;
	}
	if (outSig.length == 0u || outSig.length > 16384u) {
		return nil;
	}
	return outSig;
}

static NSString *
trim_whitespace(NSString *s)
{
	if (s == nil) {
		return @"";
	}
	NSArray<NSString *> *parts = [s componentsSeparatedByCharactersInSet:
	    [NSCharacterSet whitespaceAndNewlineCharacterSet]];
	return [parts componentsJoinedByString:@""];
}

static NSString *
mask_text(NSString *s)
{
	if (s == nil || s.length == 0u) {
		return @"";
	}
	NSUInteger n = s.length;
	if (n <= 4u) {
		return [@"" stringByPaddingToLength:n withString:@"*" startingAtIndex:0];
	}
	NSMutableString *out = [NSMutableString stringWithCapacity:n];
	[out appendString:[s substringToIndex:2]];
	for (NSUInteger i = 2u; i + 2u < n; i++) {
		[out appendString:@"*"];
	}
	[out appendString:[s substringFromIndex:n - 2u]];
	return out;
}

@interface NacToolDelegate : NSObject <NSApplicationDelegate>
@property (strong) NSWindow *window;
@property (strong) NSTextField *dataLabel;
@property (strong) NSTextField *signatureLabel;
@property (strong) NSTextField *statusLabel;
@property (strong) NSButton *signButton;
@property (copy) NSString *dataB64;
@property (copy) NSString *signatureB64;
@end

@interface NacToolDelegate ()
- (NSTextField *)labelWithString:(NSString *)text frame:(NSRect)frame;
- (void)setStatus:(NSString *)status;
- (void)loadData:(id)sender;
- (void)signData:(id)sender;
- (void)copySignature:(id)sender;
- (void)clearAll:(id)sender;
@end

@implementation NacToolDelegate

- (NSTextField *)labelWithString:(NSString *)text frame:(NSRect)frame
{
	NSTextField *label = [NSTextField labelWithString:text];
	label.frame = frame;
	label.lineBreakMode = NSLineBreakByCharWrapping;
	label.maximumNumberOfLines = 4;
	label.font = [NSFont monospacedSystemFontOfSize:11 weight:NSFontWeightRegular];
	label.selectable = NO;
	return label;
}

- (void)applicationDidFinishLaunching:(NSNotification *)notification
{
	(void)notification;
	[NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];
	self.window = [[NSWindow alloc]
	    initWithContentRect:NSMakeRect(0, 0, 660, 440)
	    styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable |
	    NSWindowStyleMaskMiniaturizable)
	    backing:NSBackingStoreBuffered
	    defer:NO];
	self.window.title = @"iDroid NAC 离线签名工具";
	NSView *view = self.window.contentView;

	NSTextField *instructions = [NSTextField labelWithString:
	    @"1. 在 Android 端复制完整数据，回到这里点击“从剪贴板读取”。\n"
	    @"2. 点击“计算 NAC 签名”，然后把签名复制回 Android。\n"
	    @"工具本身不登录 Apple ID、不主动联网；签名由 macOS 的 AAAbsintheSigner 完成。"];
	instructions.frame = NSMakeRect(20, 370, 620, 50);
	instructions.maximumNumberOfLines = 3;
	[view addSubview:instructions];

	NSButton *load = [NSButton buttonWithTitle:@"从剪贴板读取数据"
	    target:self action:@selector(loadData:)];
	load.frame = NSMakeRect(20, 328, 190, 30);
	[view addSubview:load];

	self.dataLabel = [self labelWithString:@"" frame:NSMakeRect(20, 275, 620, 45)];
	[view addSubview:self.dataLabel];

	self.signButton = [NSButton buttonWithTitle:@"计算 NAC 签名"
	    target:self action:@selector(signData:)];
	self.signButton.frame = NSMakeRect(20, 232, 190, 30);
	[view addSubview:self.signButton];

	self.signatureLabel = [self labelWithString:@"" frame:NSMakeRect(20, 180, 620, 45)];
	[view addSubview:self.signatureLabel];

	NSButton *copy = [NSButton buttonWithTitle:@"复制签名"
	    target:self action:@selector(copySignature:)];
	copy.frame = NSMakeRect(20, 138, 150, 30);
	[view addSubview:copy];

	NSButton *clear = [NSButton buttonWithTitle:@"清空"
	    target:self action:@selector(clearAll:)];
	clear.frame = NSMakeRect(185, 138, 90, 30);
	[view addSubview:clear];

	self.statusLabel = [NSTextField labelWithString:
	    @"就绪。工具本身不登录 Apple ID；签名由系统 AAAbsintheSigner 完成。"];
	self.statusLabel.frame = NSMakeRect(20, 100, 620, 30);
	[self.window.contentView addSubview:self.statusLabel];

	[self.window center];
	[self.window makeKeyAndOrderFront:nil];
	[NSApp activateIgnoringOtherApps:YES];
}

- (void)setStatus:(NSString *)status
{
	self.statusLabel.stringValue = status != nil ? status : @"";
}

- (void)loadData:(id)sender
{
	(void)sender;
	NSPasteboard *pb = [NSPasteboard generalPasteboard];
	NSString *s = [pb stringForType:NSPasteboardTypeString];
	if (s == nil || s.length == 0u) {
		[self setStatus:@"剪贴板里没有文本。"];
		return;
	}
	NSString *clean = trim_whitespace(s);
	if ([clean containsString:@"*"]) {
		[self setStatus:@"这是屏幕上打星号的掩码，不是完整数据；请回到 Android 点“复制完整数据”。"];
		return;
	}
	NSData *d = [[NSData alloc] initWithBase64EncodedString:clean options:0];
	if (d.length == 0u) {
		[self setStatus:@"剪贴板内容不是有效的 Base64 数据。"];
		return;
	}
	self.dataB64 = clean;
	self.signatureB64 = nil;
	self.dataLabel.stringValue = mask_text(clean);
	self.signatureLabel.stringValue = @"";
	[self setStatus:[NSString stringWithFormat:@"已读取 %lu 字节数据，等待计算。",
	    (unsigned long)d.length]];
}

- (void)signData:(id)sender
{
	(void)sender;
	if (self.dataB64.length == 0u) {
		[self setStatus:@"请先从剪贴板读取 Android 数据。"];
		return;
	}
	NSData *d = [[NSData alloc] initWithBase64EncodedString:self.dataB64 options:0];
	if (d.length == 0u) {
		[self setStatus:@"已读取的数据不是有效的 Base64。"];
		return;
	}
	id signer = load_absinthe_signer();
	if (signer == nil) {
		[self setStatus:@"无法加载 AppleAccount.framework / AAAbsintheSigner。"];
		return;
	}
	self.signatureB64 = nil;
	self.signatureLabel.stringValue = @"";
	self.signButton.enabled = NO;
	[self setStatus:@"正在调用 Mac 的 AAAbsintheSigner…"];
	__weak NacToolDelegate *weakSelf = self;
	dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
		NSError *err = nil;
		NSData *sig = perform_nac_sign(signer, d, &err);
		NSString *sigB64 = sig != nil ? [sig base64EncodedStringWithOptions:0] : nil;
		dispatch_async(dispatch_get_main_queue(), ^{
			NacToolDelegate *strongSelf = weakSelf;
			if (strongSelf == nil) {
				return;
			}
			strongSelf.signButton.enabled = YES;
			if (sigB64.length > 0u) {
				strongSelf.signatureB64 = sigB64;
				strongSelf.signatureLabel.stringValue = mask_text(sigB64);
				[strongSelf setStatus:
				    @"签名已生成，点击“复制签名”后粘贴回 Android。"] ;
			} else if (err != nil) {
				[strongSelf setStatus:[NSString stringWithFormat:
				    @"签名失败：%@ (%ld)", err.domain, (long)err.code]];
			} else {
				[strongSelf setStatus:@"签名失败：未返回签名。"];
			}
		});
	});
}

- (void)copySignature:(id)sender
{
	(void)sender;
	if (self.signatureB64.length == 0u) {
		[self setStatus:@"还没有可复制的签名。"];
		return;
	}
	NSPasteboard *pb = [NSPasteboard generalPasteboard];
	[pb clearContents];
	[pb setString:self.signatureB64 forType:NSPasteboardTypeString];
	[self setStatus:@"NAC 签名已复制到剪贴板。"];
}

- (void)clearAll:(id)sender
{
	(void)sender;
	self.dataB64 = nil;
	self.signatureB64 = nil;
	self.dataLabel.stringValue = @"";
	self.signatureLabel.stringValue = @"";
	[self setStatus:@"已清空本机内存里的数据和签名。"];
}

- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication *)sender
{
	(void)sender;
	return YES;
}

@end

static NacToolDelegate *gDelegate = nil;

int
main(int argc, const char **argv)
{
	@autoreleasepool {
		NSApplication *app = [NSApplication sharedApplication];
		gDelegate = [[NacToolDelegate alloc] init];
		app.delegate = gDelegate;
		[app run];
		(void)argc;
		(void)argv;
	}
	return 0;
}
