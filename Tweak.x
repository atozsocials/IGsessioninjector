#import <CommonCrypto/CommonDigest.h>
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>

static NSString *const kIGSessionFilename = @"ig_session.json";
static NSString *const kIGAppliedSessionFilename = @"ig_session.applied.json";
static NSString *const kIGExportSessionFilename = @"ig_session.export.json";
static NSString *const kIGSharedDirectory = @"/var/jb/var/mobile/Media/IGTokenInjector";
static NSString *const kIGAuthDefaultsKey = @"com.igtokeninjector.authorization";
static NSString *const kIGLastSharedHashDefaultsKey = @"com.igtokeninjector.lastAppliedSharedHash";

static const void *kIGGestureAttachedKey = &kIGGestureAttachedKey;

static NSString *gIGAuthorizationToken = nil;
static BOOL gIGAuthorizationLoaded = NO;

#pragma mark - Thread-Safe Authorization Cache

static dispatch_queue_t IGAuthSyncQueue(void) {
    static dispatch_queue_t queue = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        queue = dispatch_queue_create("com.igtokeninjector.auth.sync", DISPATCH_QUEUE_SERIAL);
    });
    return queue;
}

static NSString *IGCurrentAuthorizationToken(void) {
    __block NSString *token = nil;
    dispatch_sync(IGAuthSyncQueue(), ^{
        if (!gIGAuthorizationLoaded) {
            NSString *stored = [[NSUserDefaults standardUserDefaults] stringForKey:kIGAuthDefaultsKey];
            NSString *trimmed = [stored stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
            gIGAuthorizationToken = (trimmed.length > 0) ? [trimmed copy] : nil;
            gIGAuthorizationLoaded = YES;
        }
        token = gIGAuthorizationToken;
    });
    return token;
}

static void IGSetAuthorizationToken(NSString *token) {
    NSString *trimmed = [token stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    NSString *normalized = (trimmed.length > 0) ? [trimmed copy] : nil;

    dispatch_sync(IGAuthSyncQueue(), ^{
        gIGAuthorizationToken = normalized;
        gIGAuthorizationLoaded = YES;
    });

    NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
    if (normalized) {
        [defaults setObject:normalized forKey:kIGAuthDefaultsKey];
    } else {
        [defaults removeObjectForKey:kIGAuthDefaultsKey];
    }
    [defaults synchronize];
}

#pragma mark - URL & Request Helpers

static BOOL IGIsInstagramHost(NSString *host) {
    if (host.length == 0) {
        return NO;
    }
    NSString *lower = host.lowercaseString;
    return [lower isEqualToString:@"instagram.com"] || [lower hasSuffix:@".instagram.com"];
}

static BOOL IGIsInstagramURL(NSURL *url) {
    return IGIsInstagramHost(url.host);
}

static NSURLRequest *IGRequestWithInjectedAuthorization(NSURLRequest *request) {
    if (!request) {
        return nil;
    }
    NSString *token = IGCurrentAuthorizationToken();
    if (token.length == 0 || !IGIsInstagramURL(request.URL)) {
        return request;
    }
    NSString *existing = [request valueForHTTPHeaderField:@"Authorization"];
    if (existing.length > 0) {
        return request;
    }
    NSMutableURLRequest *mutableRequest = [request mutableCopy];
    [mutableRequest setValue:token forHTTPHeaderField:@"Authorization"];
    return mutableRequest;
}

#pragma mark - Data & Parsing Helpers

static NSString *IGStringValue(id value) {
    if ([value isKindOfClass:[NSString class]]) {
        return (NSString *)value;
    }
    if ([value isKindOfClass:[NSNumber class]]) {
        return [(NSNumber *)value stringValue];
    }
    return nil;
}

static BOOL IGBoolValue(id value, BOOL defaultValue) {
    if ([value isKindOfClass:[NSNumber class]]) {
        return [(NSNumber *)value boolValue];
    }
    if ([value isKindOfClass:[NSString class]]) {
        NSString *lower = [(NSString *)value lowercaseString];
        if ([lower isEqualToString:@"true"] || [lower isEqualToString:@"1"] || [lower isEqualToString:@"yes"]) {
            return YES;
        }
        if ([lower isEqualToString:@"false"] || [lower isEqualToString:@"0"] || [lower isEqualToString:@"no"]) {
            return NO;
        }
    }
    return defaultValue;
}

static NSDate *IGParseExpirationDate(id rawValue) {
    NSDate *defaultExpiry = [NSDate dateWithTimeIntervalSinceNow:(60.0 * 60.0 * 24.0 * 365.0)];
    if (!rawValue || rawValue == [NSNull null]) {
        return defaultExpiry;
    }
    if ([rawValue isKindOfClass:[NSNumber class]]) {
        double ts = [(NSNumber *)rawValue doubleValue];
        if (ts > 0.0) {
            return [NSDate dateWithTimeIntervalSince1970:ts];
        }
        return defaultExpiry;
    }
    if ([rawValue isKindOfClass:[NSString class]]) {
        NSString *str = [(NSString *)rawValue stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        if (str.length == 0) {
            return defaultExpiry;
        }
        double ts = str.doubleValue;
        if (ts > 1000000000.0) {
            return [NSDate dateWithTimeIntervalSince1970:ts];
        }
        NSISO8601DateFormatter *isoFormatter = [[NSISO8601DateFormatter alloc] init];
        isoFormatter.formatOptions = NSISO8601DateFormatWithInternetDateTime | NSISO8601DateFormatWithFractionalSeconds;
        NSDate *parsed = [isoFormatter dateFromString:str];
        if (!parsed) {
            isoFormatter.formatOptions = NSISO8601DateFormatWithInternetDateTime;
            parsed = [isoFormatter dateFromString:str];
        }
        if (parsed) {
            return parsed;
        }
    }
    return defaultExpiry;
}

static id IGSanitizePlistObject(id obj) {
    if (!obj || obj == [NSNull null]) {
        return nil;
    }
    if ([obj isKindOfClass:[NSString class]] ||
        [obj isKindOfClass:[NSNumber class]] ||
        [obj isKindOfClass:[NSDate class]] ||
        [obj isKindOfClass:[NSData class]]) {
        return obj;
    }
    if ([obj isKindOfClass:[NSArray class]]) {
        NSMutableArray *clean = [NSMutableArray array];
        for (id item in (NSArray *)obj) {
            id sanitized = IGSanitizePlistObject(item);
            if (sanitized) {
                [clean addObject:sanitized];
            }
        }
        return clean;
    }
    if ([obj isKindOfClass:[NSDictionary class]]) {
        NSMutableDictionary *clean = [NSMutableDictionary dictionary];
        [(NSDictionary *)obj enumerateKeysAndObjectsUsingBlock:^(id key, id val, BOOL *stop) {
            if ([key isKindOfClass:[NSString class]]) {
                id sanitized = IGSanitizePlistObject(val);
                if (sanitized) {
                    clean[key] = sanitized;
                }
            }
        }];
        return clean;
    }
    return nil;
}

static NSString *IGSHA256Hex(NSData *data) {
    if (data.length == 0) {
        return @"";
    }
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(data.bytes, (CC_LONG)data.length, digest);
    NSMutableString *hex = [NSMutableString stringWithCapacity:(CC_SHA256_DIGEST_LENGTH * 2)];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) {
        [hex appendFormat:@"%02x", digest[i]];
    }
    return hex;
}

static CFStringRef IGSecAccessibleAttribute(NSString *name) {
    if (name.length == 0) {
        return kSecAttrAccessibleAfterFirstUnlock;
    }
    NSString *lower = name.lowercaseString;
    if ([lower isEqualToString:@"whenunlocked"]) {
        return kSecAttrAccessibleWhenUnlocked;
    }
    if ([lower isEqualToString:@"whenunlockedthisdeviceonly"]) {
        return kSecAttrAccessibleWhenUnlockedThisDeviceOnly;
    }
    if ([lower isEqualToString:@"afterfirstunlockthisdeviceonly"]) {
        return kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly;
    }
    return kSecAttrAccessibleAfterFirstUnlock;
}

#pragma mark - Injection Report

@interface IGInjectionReport : NSObject
@property (nonatomic, assign) NSInteger cookiesInjected;
@property (nonatomic, assign) NSInteger cookiesFailed;
@property (nonatomic, assign) BOOL authorizationUpdated;
@property (nonatomic, assign) BOOL authorizationCleared;
@property (nonatomic, assign) NSInteger keychainInjected;
@property (nonatomic, assign) NSInteger keychainFailed;
@property (nonatomic, assign) NSInteger userDefaultsUpdated;
@property (nonatomic, strong) NSMutableArray<NSString *> *errors;
- (NSString *)humanReadableSummary;
@end

@implementation IGInjectionReport

- (instancetype)init {
    self = [super init];
    if (self) {
        _errors = [NSMutableArray array];
    }
    return self;
}

- (NSString *)humanReadableSummary {
    NSMutableArray<NSString *> *lines = [NSMutableArray array];
    [lines addObject:[NSString stringWithFormat:@"Cookies: %ld injected%@",
                      (long)self.cookiesInjected,
                      self.cookiesFailed > 0 ? [NSString stringWithFormat:@" (%ld failed)", (long)self.cookiesFailed] : @""]];

    if (self.authorizationUpdated) {
        [lines addObject:@"Authorization: updated"];
    } else if (self.authorizationCleared) {
        [lines addObject:@"Authorization: cleared"];
    }

    if (self.keychainInjected > 0 || self.keychainFailed > 0) {
        [lines addObject:[NSString stringWithFormat:@"Keychain: %ld written%@",
                          (long)self.keychainInjected,
                          self.keychainFailed > 0 ? [NSString stringWithFormat:@" (%ld failed)", (long)self.keychainFailed] : @""]];
    }

    if (self.userDefaultsUpdated > 0) {
        [lines addObject:[NSString stringWithFormat:@"NSUserDefaults: %ld keys updated", (long)self.userDefaultsUpdated]];
    }

    if (self.errors.count > 0) {
        NSUInteger maxShown = MIN(self.errors.count, (NSUInteger)3);
        NSArray<NSString *> *preview = [self.errors subarrayWithRange:NSMakeRange(0, maxShown)];
        [lines addObject:[NSString stringWithFormat:@"Warnings: %@", [preview componentsJoinedByString:@"; "]]];
    }

    return [lines componentsJoinedByString:@"\n"];
}

@end

#pragma mark - Cookie, Keychain, Defaults & Session Injection

static void IGFlushCookieStorage(NSHTTPCookieStorage *storage) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wundeclared-selector"
    if ([storage respondsToSelector:@selector(_saveCookies)]) {
        [storage performSelector:@selector(_saveCookies)];
    }
#pragma clang diagnostic pop
}

static NSArray<NSDictionary *> *IGNormalizeCookiesInput(id cookiesObj, NSArray<NSString *> *defaultDomains, IGInjectionReport *report) {
    NSMutableArray<NSDictionary *> *normalized = [NSMutableArray array];
    NSArray<NSString *> *domains = (defaultDomains.count > 0) ? defaultDomains : @[@".instagram.com"];

    if ([cookiesObj isKindOfClass:[NSArray class]]) {
        for (id item in (NSArray *)cookiesObj) {
            if (![item isKindOfClass:[NSDictionary class]]) {
                report.cookiesFailed++;
                [report.errors addObject:@"Skipped non-object cookie entry"];
                continue;
            }
            NSDictionary *entry = (NSDictionary *)item;
            NSString *name = IGStringValue(entry[@"name"]);
            NSString *value = IGStringValue(entry[@"value"]);
            if (name.length == 0 || !value) {
                report.cookiesFailed++;
                [report.errors addObject:@"Skipped cookie missing name or value"];
                continue;
            }
            NSString *domain = IGStringValue(entry[@"domain"]);
            NSString *path = IGStringValue(entry[@"path"]);
            BOOL secure = IGBoolValue(entry[@"secure"], YES);
            BOOL httpOnly = IGBoolValue(entry[@"httpOnly"] ?: entry[@"http_only"], NO);
            NSDate *expires = IGParseExpirationDate(entry[@"expires"] ?: entry[@"expirationDate"]);

            [normalized addObject:@{
                @"name": name,
                @"value": value,
                @"domain": domain.length > 0 ? domain : @".instagram.com",
                @"path": path.length > 0 ? path : @"/",
                @"secure": @(secure),
                @"httpOnly": @(httpOnly),
                @"expires": expires
            }];
        }
    } else if ([cookiesObj isKindOfClass:[NSDictionary class]]) {
        [(NSDictionary *)cookiesObj enumerateKeysAndObjectsUsingBlock:^(id keyObj, id valObj, BOOL *stop) {
            NSString *name = IGStringValue(keyObj);
            if (name.length == 0) {
                return;
            }
            if ([valObj isKindOfClass:[NSDictionary class]]) {
                NSDictionary *entry = (NSDictionary *)valObj;
                NSString *value = IGStringValue(entry[@"value"]);
                if (!value) {
                    report.cookiesFailed++;
                    return;
                }
                NSString *domain = IGStringValue(entry[@"domain"]);
                NSString *path = IGStringValue(entry[@"path"]);
                BOOL secure = IGBoolValue(entry[@"secure"], YES);
                BOOL httpOnly = IGBoolValue(entry[@"httpOnly"] ?: entry[@"http_only"], NO);
                NSDate *expires = IGParseExpirationDate(entry[@"expires"] ?: entry[@"expirationDate"]);

                [normalized addObject:@{
                    @"name": name,
                    @"value": value,
                    @"domain": domain.length > 0 ? domain : @".instagram.com",
                    @"path": path.length > 0 ? path : @"/",
                    @"secure": @(secure),
                    @"httpOnly": @(httpOnly),
                    @"expires": expires
                }];
            } else {
                NSString *value = IGStringValue(valObj);
                if (!value) {
                    report.cookiesFailed++;
                    return;
                }
                NSDate *expires = IGParseExpirationDate(nil);
                for (NSString *domain in domains) {
                    if (domain.length == 0) {
                        continue;
                    }
                    [normalized addObject:@{
                        @"name": name,
                        @"value": value,
                        @"domain": domain,
                        @"path": @"/",
                        @"secure": @YES,
                        @"httpOnly": @NO,
                        @"expires": expires
                    }];
                }
            }
        }];
    } else if ([cookiesObj isKindOfClass:[NSString class]]) {
        NSArray<NSString *> *parts = [(NSString *)cookiesObj componentsSeparatedByString:@";"];
        NSDate *expires = IGParseExpirationDate(nil);
        for (NSString *part in parts) {
            NSRange eqRange = [part rangeOfString:@"="];
            if (eqRange.location == NSNotFound) {
                continue;
            }
            NSString *name = [[part substringToIndex:eqRange.location]
                              stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
            NSString *value = [[part substringFromIndex:(eqRange.location + 1)]
                               stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
            if (name.length == 0) {
                continue;
            }
            for (NSString *domain in domains) {
                if (domain.length == 0) {
                    continue;
                }
                [normalized addObject:@{
                    @"name": name,
                    @"value": value,
                    @"domain": domain,
                    @"path": @"/",
                    @"secure": @YES,
                    @"httpOnly": @NO,
                    @"expires": expires
                }];
            }
        }
    }

    return normalized;
}

static BOOL IGWriteKeychainEntry(NSDictionary *entry, NSString **errorMessageOut) {
    NSString *service = IGStringValue(entry[@"service"]);
    NSString *account = IGStringValue(entry[@"account"]);
    NSString *accessGroup = IGStringValue(entry[@"accessGroup"] ?: entry[@"access_group"]);
    NSString *accessibleName = IGStringValue(entry[@"accessible"]);
    NSString *label = IGStringValue(entry[@"label"]);
    NSString *genericStr = IGStringValue(entry[@"generic"]);

    NSData *secretData = nil;
    id rawDataField = entry[@"data"] ?: entry[@"data_base64"];
    id rawValueField = entry[@"value"];

    if ([rawDataField isKindOfClass:[NSString class]]) {
        NSString *encoding = [IGStringValue(entry[@"encoding"]) lowercaseString];
        if ([encoding isEqualToString:@"utf8"] || [encoding isEqualToString:@"utf-8"] || [encoding isEqualToString:@"string"]) {
            secretData = [(NSString *)rawDataField dataUsingEncoding:NSUTF8StringEncoding];
        } else {
            secretData = [[NSData alloc] initWithBase64EncodedString:(NSString *)rawDataField
                                                             options:NSDataBase64DecodingIgnoreUnknownCharacters];
            if (!secretData && ((NSString *)rawDataField).length > 0) {
                if (errorMessageOut) {
                    *errorMessageOut = [NSString stringWithFormat:@"Invalid base64 data for keychain %@/%@",
                                        service ?: @"(no-service)", account ?: @"(no-account)"];
                }
                return NO;
            }
        }
    } else if (rawValueField && rawValueField != [NSNull null]) {
        NSString *valStr = IGStringValue(rawValueField);
        if (valStr) {
            secretData = [valStr dataUsingEncoding:NSUTF8StringEncoding];
        }
    }

    if (!secretData) {
        if (errorMessageOut) {
            *errorMessageOut = [NSString stringWithFormat:@"Missing value/data for keychain %@/%@",
                                service ?: @"(no-service)", account ?: @"(no-account)"];
        }
        return NO;
    }

    NSMutableDictionary *baseQuery = [NSMutableDictionary dictionary];
    baseQuery[(__bridge id)kSecClass] = (__bridge id)kSecClassGenericPassword;
    if (service.length > 0) {
        baseQuery[(__bridge id)kSecAttrService] = service;
    }
    if (account.length > 0) {
        baseQuery[(__bridge id)kSecAttrAccount] = account;
    }
    if (accessGroup.length > 0) {
        baseQuery[(__bridge id)kSecAttrAccessGroup] = accessGroup;
    }

    SecItemDelete((__bridge CFDictionaryRef)baseQuery);

    NSMutableDictionary *addQuery = [baseQuery mutableCopy];
    addQuery[(__bridge id)kSecValueData] = secretData;
    addQuery[(__bridge id)kSecAttrAccessible] = (__bridge id)IGSecAccessibleAttribute(accessibleName);
    if (label.length > 0) {
        addQuery[(__bridge id)kSecAttrLabel] = label;
    }
    if (genericStr.length > 0) {
        addQuery[(__bridge id)kSecAttrGeneric] = [genericStr dataUsingEncoding:NSUTF8StringEncoding];
    }

    OSStatus status = SecItemAdd((__bridge CFDictionaryRef)addQuery, NULL);

    if (status == errSecMissingEntitlement && accessGroup.length > 0) {
        // Fallback to the active app/Crane default access group if the bundle's prefix does not match this device.
        [baseQuery removeObjectForKey:(__bridge id)kSecAttrAccessGroup];
        [addQuery removeObjectForKey:(__bridge id)kSecAttrAccessGroup];
        SecItemDelete((__bridge CFDictionaryRef)baseQuery);
        status = SecItemAdd((__bridge CFDictionaryRef)addQuery, NULL);
    }

    if (status != errSecSuccess) {
        if (errorMessageOut) {
            *errorMessageOut = [NSString stringWithFormat:@"SecItemAdd failed (%d) for %@/%@",
                                (int)status, service ?: @"(no-service)", account ?: @"(no-account)"];
        }
        return NO;
    }
    return YES;
}

static IGInjectionReport *IGApplySessionDictionary(NSDictionary *bundle) {
    IGInjectionReport *report = [[IGInjectionReport alloc] init];

    // 1. Cookies
    BOOL clearAllCookies = IGBoolValue(bundle[@"clear_existing_cookies"], NO);
    NSMutableArray<NSString *> *defaultDomains = [NSMutableArray array];
    if ([bundle[@"cookie_domains"] isKindOfClass:[NSArray class]]) {
        for (id d in (NSArray *)bundle[@"cookie_domains"]) {
            NSString *domainStr = IGStringValue(d);
            if (domainStr.length > 0) {
                [defaultDomains addObject:domainStr];
            }
        }
    }

    id cookiesObj = bundle[@"cookies"];
    if (cookiesObj && cookiesObj != [NSNull null]) {
        NSArray<NSDictionary *> *normalizedCookies = IGNormalizeCookiesInput(cookiesObj, defaultDomains, report);
        NSHTTPCookieStorage *storage = [NSHTTPCookieStorage sharedHTTPCookieStorage];

        NSMutableSet<NSString *> *incomingNames = [NSMutableSet set];
        for (NSDictionary *item in normalizedCookies) {
            [incomingNames addObject:item[@"name"]];
        }

        NSArray<NSHTTPCookie *> *existingCookies = [storage.cookies copy];
        for (NSHTTPCookie *existing in existingCookies) {
            if (!IGIsInstagramHost(existing.domain)) {
                continue;
            }
            if (clearAllCookies || [incomingNames containsObject:existing.name]) {
                [storage deleteCookie:existing];
            }
        }

        for (NSDictionary *item in normalizedCookies) {
            NSMutableDictionary *props = [NSMutableDictionary dictionary];
            props[NSHTTPCookieName] = item[@"name"];
            props[NSHTTPCookieValue] = item[@"value"];
            props[NSHTTPCookieDomain] = item[@"domain"];
            props[NSHTTPCookiePath] = item[@"path"];
            props[NSHTTPCookieVersion] = @"0";
            if ([item[@"secure"] boolValue]) {
                props[NSHTTPCookieSecure] = @"TRUE";
            }
            if ([item[@"httpOnly"] boolValue]) {
                props[@"HttpOnly"] = @"TRUE";
            }
            if ([item[@"expires"] isKindOfClass:[NSDate class]]) {
                props[NSHTTPCookieExpires] = item[@"expires"];
            }

            NSHTTPCookie *cookie = [NSHTTPCookie cookieWithProperties:props];
            if (cookie) {
                [storage setCookie:cookie];
                report.cookiesInjected++;
            } else {
                report.cookiesFailed++;
                [report.errors addObject:[NSString stringWithFormat:@"Invalid cookie '%@'", item[@"name"]]];
            }
        }

        IGFlushCookieStorage(storage);
    } else if (clearAllCookies) {
        NSHTTPCookieStorage *storage = [NSHTTPCookieStorage sharedHTTPCookieStorage];
        for (NSHTTPCookie *existing in [storage.cookies copy]) {
            if (IGIsInstagramHost(existing.domain)) {
                [storage deleteCookie:existing];
            }
        }
        IGFlushCookieStorage(storage);
    }

    // 2. Authorization header override
    if (bundle[@"authorization"] != nil) {
        id authVal = bundle[@"authorization"];
        if (authVal == [NSNull null]) {
            IGSetAuthorizationToken(nil);
            report.authorizationCleared = YES;
        } else if ([authVal isKindOfClass:[NSString class]]) {
            NSString *trimmed = [(NSString *)authVal stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
            if (trimmed.length > 0) {
                IGSetAuthorizationToken(trimmed);
                report.authorizationUpdated = YES;
            } else {
                IGSetAuthorizationToken(nil);
                report.authorizationCleared = YES;
            }
        }
    }

    // 3. Keychain entries (scoped automatically to the active Crane container)
    id keychainObj = bundle[@"keychain"];
    if ([keychainObj isKindOfClass:[NSArray class]]) {
        for (id item in (NSArray *)keychainObj) {
            if (![item isKindOfClass:[NSDictionary class]]) {
                report.keychainFailed++;
                [report.errors addObject:@"Skipped non-object keychain entry"];
                continue;
            }
            NSString *kcError = nil;
            if (IGWriteKeychainEntry((NSDictionary *)item, &kcError)) {
                report.keychainInjected++;
            } else {
                report.keychainFailed++;
                if (kcError) {
                    [report.errors addObject:kcError];
                }
            }
        }
    }

    // 4. NSUserDefaults entries (scoped automatically to the active Crane container)
    id defaultsObj = bundle[@"user_defaults"];
    if ([defaultsObj isKindOfClass:[NSDictionary class]]) {
        NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
        [(NSDictionary *)defaultsObj enumerateKeysAndObjectsUsingBlock:^(id keyObj, id valObj, BOOL *stop) {
            if (![keyObj isKindOfClass:[NSString class]]) {
                return;
            }
            NSString *key = (NSString *)keyObj;
            if (valObj == [NSNull null]) {
                [defaults removeObjectForKey:key];
                report.userDefaultsUpdated++;
                return;
            }
            id sanitized = IGSanitizePlistObject(valObj);
            if (sanitized) {
                [defaults setObject:sanitized forKey:key];
                report.userDefaultsUpdated++;
            } else {
                [report.errors addObject:[NSString stringWithFormat:@"Skipped unsupported user_defaults value for '%@'", key]];
            }
        }];
        [defaults synchronize];
    }

    NSLog(@"[IGTokenInjector] Session applied:\n%@", [report humanReadableSummary]);
    return report;
}

static IGInjectionReport *IGApplySessionJSONData(NSData *data, NSError **outError) {
    if (data.length == 0) {
        if (outError) {
            *outError = [NSError errorWithDomain:@"IGTokenInjector"
                                            code:1
                                        userInfo:@{NSLocalizedDescriptionKey: @"Session JSON data is empty."}];
        }
        return nil;
    }

    NSError *jsonError = nil;
    id parsed = [NSJSONSerialization JSONObjectWithData:data options:0 error:&jsonError];
    if (jsonError || ![parsed isKindOfClass:[NSDictionary class]]) {
        if (outError) {
            *outError = jsonError ?: [NSError errorWithDomain:@"IGTokenInjector"
                                                         code:2
                                                     userInfo:@{NSLocalizedDescriptionKey: @"Top-level JSON must be an object."}];
        }
        return nil;
    }

    return IGApplySessionDictionary((NSDictionary *)parsed);
}

#pragma mark - File Discovery & Automatic Launch Injection

static NSString *IGContainerDocumentsDirectory(void) {
    return NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
}

static NSString *IGFindPendingSessionFilePath(BOOL *isSharedPathOut) {
    NSFileManager *fm = [NSFileManager defaultManager];

    NSString *docsDir = IGContainerDocumentsDirectory();
    if (docsDir.length > 0) {
        NSString *containerPath = [docsDir stringByAppendingPathComponent:kIGSessionFilename];
        if ([fm isReadableFileAtPath:containerPath]) {
            if (isSharedPathOut) {
                *isSharedPathOut = NO;
            }
            return containerPath;
        }
    }

    NSString *sharedPath = [kIGSharedDirectory stringByAppendingPathComponent:kIGSessionFilename];
    if ([fm isReadableFileAtPath:sharedPath]) {
        if (isSharedPathOut) {
            *isSharedPathOut = YES;
        }
        return sharedPath;
    }

    return nil;
}

static IGInjectionReport *IGApplyPendingSessionFile(BOOL respectSharedHashDedup, NSString **appliedPathOut, NSError **errorOut) {
    BOOL isSharedPath = NO;
    NSString *pendingPath = IGFindPendingSessionFilePath(&isSharedPath);
    if (pendingPath.length == 0) {
        return nil;
    }

    NSError *readError = nil;
    NSData *data = [NSData dataWithContentsOfFile:pendingPath options:0 error:&readError];
    if (readError || data.length == 0) {
        if (errorOut) {
            *errorOut = readError ?: [NSError errorWithDomain:@"IGTokenInjector"
                                                         code:3
                                                     userInfo:@{NSLocalizedDescriptionKey: @"Failed to read ig_session.json."}];
        }
        return nil;
    }

    NSString *fileHash = IGSHA256Hex(data);
    if (respectSharedHashDedup && isSharedPath) {
        NSString *lastHash = [[NSUserDefaults standardUserDefaults] stringForKey:kIGLastSharedHashDefaultsKey];
        if ([lastHash isEqualToString:fileHash]) {
            NSLog(@"[IGTokenInjector] Skipping already-applied shared session file at %@", pendingPath);
            return nil;
        }
    }

    NSError *parseError = nil;
    IGInjectionReport *report = IGApplySessionJSONData(data, &parseError);
    if (!report) {
        if (errorOut) {
            *errorOut = parseError;
        }
        return nil;
    }

    if (appliedPathOut) {
        *appliedPathOut = pendingPath;
    }

    NSString *appliedPath = [[pendingPath stringByDeletingLastPathComponent]
                             stringByAppendingPathComponent:kIGAppliedSessionFilename];
    NSFileManager *fm = [NSFileManager defaultManager];
    if ([fm fileExistsAtPath:appliedPath]) {
        [fm removeItemAtPath:appliedPath error:nil];
    }

    NSError *moveError = nil;
    if (![fm moveItemAtPath:pendingPath toPath:appliedPath error:&moveError]) {
        NSLog(@"[IGTokenInjector] Applied %@ but could not rename to %@: %@",
              pendingPath, appliedPath, moveError.localizedDescription);
        if (isSharedPath && fileHash.length > 0) {
            NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
            [defaults setObject:fileHash forKey:kIGLastSharedHashDefaultsKey];
            [defaults synchronize];
        }
    } else {
        NSLog(@"[IGTokenInjector] Renamed %@ -> %@", pendingPath, appliedPath);
        if (isSharedPath) {
            NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
            [defaults removeObjectForKey:kIGLastSharedHashDefaultsKey];
            [defaults synchronize];
        }
    }

    return report;
}

static void IGRunAutoInjectionOnce(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        NSString *appliedPath = nil;
        NSError *error = nil;
        IGInjectionReport *report = IGApplyPendingSessionFile(YES, &appliedPath, &error);
        if (report) {
            NSLog(@"[IGTokenInjector] Auto-injected session from %@", appliedPath);
        } else if (error) {
            NSLog(@"[IGTokenInjector] Auto-injection error: %@", error.localizedDescription);
        }
    });
}

#pragma mark - Session Export / Inspection

static NSString *IGExportCurrentSessionJSON(NSInteger *cookieCountOut, NSArray<NSString *> **cookieNamesOut) {
    NSHTTPCookieStorage *storage = [NSHTTPCookieStorage sharedHTTPCookieStorage];
    NSMutableArray<NSDictionary *> *exportedCookies = [NSMutableArray array];
    NSMutableArray<NSString *> *names = [NSMutableArray array];

    for (NSHTTPCookie *cookie in storage.cookies) {
        if (!IGIsInstagramHost(cookie.domain)) {
            continue;
        }
        NSMutableDictionary *entry = [NSMutableDictionary dictionary];
        entry[@"name"] = cookie.name ?: @"";
        entry[@"value"] = cookie.value ?: @"";
        entry[@"domain"] = cookie.domain ?: @".instagram.com";
        entry[@"path"] = cookie.path ?: @"/";
        entry[@"secure"] = @(cookie.isSecure);
        entry[@"httpOnly"] = @(cookie.isHTTPOnly);
        if (cookie.expiresDate) {
            entry[@"expires"] = @((long long)cookie.expiresDate.timeIntervalSince1970);
        }
        [exportedCookies addObject:entry];
        if (cookie.name.length > 0) {
            [names addObject:cookie.name];
        }
    }

    if (cookieCountOut) {
        *cookieCountOut = (NSInteger)exportedCookies.count;
    }
    if (cookieNamesOut) {
        *cookieNamesOut = names;
    }

    NSMutableDictionary *bundle = [NSMutableDictionary dictionary];
    bundle[@"cookies"] = exportedCookies;

    NSString *auth = IGCurrentAuthorizationToken();
    if (auth.length > 0) {
        bundle[@"authorization"] = auth;
    }

    NSError *err = nil;
    NSData *jsonData = [NSJSONSerialization dataWithJSONObject:bundle
                                                       options:(NSJSONWritingPrettyPrinted | NSJSONWritingSortedKeys)
                                                         error:&err];
    if (err || !jsonData) {
        return @"{}";
    }
    return [[NSString alloc] initWithData:jsonData encoding:NSUTF8StringEncoding] ?: @"{}";
}

#pragma mark - In-App UI (3-Finger Double-Tap Menu)

static UIWindow *IGFindKeyWindow(void) {
    UIWindow *fallback = nil;
    for (UIScene *scene in [UIApplication sharedApplication].connectedScenes) {
        if (![scene isKindOfClass:[UIWindowScene class]]) {
            continue;
        }
        UIWindowScene *windowScene = (UIWindowScene *)scene;
        BOOL isForeground = (windowScene.activationState == UISceneActivationStateForegroundActive);
        for (UIWindow *window in windowScene.windows) {
            if (window.hidden || window.windowLevel != UIWindowLevelNormal) {
                continue;
            }
            if (window.isKeyWindow && isForeground) {
                return window;
            }
            if (!fallback || isForeground) {
                fallback = window;
            }
        }
    }
    return fallback;
}

static UIViewController *IGTopViewController(void) {
    UIWindow *window = IGFindKeyWindow();
    UIViewController *vc = window.rootViewController;
    while (vc) {
        if (vc.presentedViewController) {
            vc = vc.presentedViewController;
        } else if ([vc isKindOfClass:[UINavigationController class]]) {
            UIViewController *visible = [(UINavigationController *)vc visibleViewController];
            if (!visible || visible == vc) {
                break;
            }
            vc = visible;
        } else if ([vc isKindOfClass:[UITabBarController class]]) {
            UIViewController *selected = [(UITabBarController *)vc selectedViewController];
            if (!selected || selected == vc) {
                break;
            }
            vc = selected;
        } else {
            break;
        }
    }
    return vc;
}

@interface IGTokenInjectorUI : NSObject <UIGestureRecognizerDelegate>
+ (instancetype)sharedInstance;
- (void)handleThreeFingerDoubleTap:(UITapGestureRecognizer *)recognizer;
@end

@implementation IGTokenInjectorUI

+ (instancetype)sharedInstance {
    static IGTokenInjectorUI *instance = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        instance = [[IGTokenInjectorUI alloc] init];
    });
    return instance;
}

- (BOOL)gestureRecognizer:(UIGestureRecognizer *)gestureRecognizer
shouldRecognizeSimultaneouslyWithGestureRecognizer:(UIGestureRecognizer *)otherGestureRecognizer {
    return YES;
}

- (void)presentAlertController:(UIAlertController *)alert {
    dispatch_async(dispatch_get_main_queue(), ^{
        UIViewController *topVC = IGTopViewController();
        if (!topVC) {
            return;
        }
        if (alert.popoverPresentationController) {
            alert.popoverPresentationController.sourceView = topVC.view;
            alert.popoverPresentationController.sourceRect = CGRectMake(CGRectGetMidX(topVC.view.bounds),
                                                                        CGRectGetMidY(topVC.view.bounds),
                                                                        1.0,
                                                                        1.0);
            alert.popoverPresentationController.permittedArrowDirections = 0;
        }
        [topVC presentViewController:alert animated:YES completion:nil];
    });
}

- (void)presentResultAlertWithTitle:(NSString *)title message:(NSString *)message offerRestart:(BOOL)offerRestart {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:title
                                                                   message:message
                                                            preferredStyle:UIAlertControllerStyleAlert];
    if (offerRestart) {
        [alert addAction:[UIAlertAction actionWithTitle:@"Restart Instagram"
                                                  style:UIAlertActionStyleDestructive
                                                handler:^(UIAlertAction *action) {
            IGFlushCookieStorage([NSHTTPCookieStorage sharedHTTPCookieStorage]);
            [[NSUserDefaults standardUserDefaults] synchronize];
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.25 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                exit(0);
            });
        }]];
        [alert addAction:[UIAlertAction actionWithTitle:@"Later" style:UIAlertActionStyleCancel handler:nil]];
    } else {
        [alert addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
    }
    [self presentAlertController:alert];
}

- (void)applyFromClipboard {
    NSString *pasteText = [UIPasteboard generalPasteboard].string;
    if (pasteText.length == 0) {
        [self presentResultAlertWithTitle:@"Clipboard Empty"
                                  message:@"Copy a valid ig_session.json bundle to the clipboard first."
                             offerRestart:NO];
        return;
    }

    NSData *jsonData = [pasteText dataUsingEncoding:NSUTF8StringEncoding];
    NSError *error = nil;
    IGInjectionReport *report = IGApplySessionJSONData(jsonData, &error);
    if (!report) {
        [self presentResultAlertWithTitle:@"Invalid Session JSON"
                                  message:(error.localizedDescription ?: @"Could not parse JSON from clipboard.")
                             offerRestart:NO];
        return;
    }

    NSString *msg = [NSString stringWithFormat:@"%@\n\nRestart Instagram to load the injected session cleanly.",
                     [report humanReadableSummary]];
    [self presentResultAlertWithTitle:@"Session Injected" message:msg offerRestart:YES];
}

- (void)applyFromPendingFile {
    NSString *appliedPath = nil;
    NSError *error = nil;
    IGInjectionReport *report = IGApplyPendingSessionFile(NO, &appliedPath, &error);
    if (!report) {
        NSString *msg = error
            ? error.localizedDescription
            : [NSString stringWithFormat:@"No ig_session.json found in:\n1) %@\n2) %@",
               [IGContainerDocumentsDirectory() stringByAppendingPathComponent:kIGSessionFilename],
               [kIGSharedDirectory stringByAppendingPathComponent:kIGSessionFilename]];
        [self presentResultAlertWithTitle:@"No File Applied" message:msg offerRestart:NO];
        return;
    }

    NSString *msg = [NSString stringWithFormat:@"Source: %@\n\n%@\n\nRestart Instagram to load the injected session cleanly.",
                     appliedPath.lastPathComponent,
                     [report humanReadableSummary]];
    [self presentResultAlertWithTitle:@"Session File Applied" message:msg offerRestart:YES];
}

- (void)inspectAndExportCurrentSession {
    NSInteger cookieCount = 0;
    NSArray<NSString *> *cookieNames = nil;
    NSString *jsonString = IGExportCurrentSessionJSON(&cookieCount, &cookieNames);
    BOOL hasAuth = (IGCurrentAuthorizationToken().length > 0);

    NSString *namesPreview = cookieNames.count > 0
        ? [cookieNames componentsJoinedByString:@", "]
        : @"(none)";
    NSString *msg = [NSString stringWithFormat:@"Instagram cookies: %ld\nNames: %@\nAuthorization hook: %@",
                     (long)cookieCount,
                     namesPreview,
                     hasAuth ? @"active" : @"not set"];

    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"Current Container Session"
                                                                   message:msg
                                                            preferredStyle:UIAlertControllerStyleAlert];

    [alert addAction:[UIAlertAction actionWithTitle:@"Copy JSON to Clipboard"
                                              style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *action) {
        [UIPasteboard generalPasteboard].string = jsonString;
        [self presentResultAlertWithTitle:@"Copied"
                                  message:@"Current session JSON copied to clipboard."
                             offerRestart:NO];
    }]];

    [alert addAction:[UIAlertAction actionWithTitle:@"Save to Documents"
                                              style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *action) {
        NSString *exportPath = [IGContainerDocumentsDirectory() stringByAppendingPathComponent:kIGExportSessionFilename];
        NSError *writeErr = nil;
        BOOL ok = [jsonString writeToFile:exportPath atomically:YES encoding:NSUTF8StringEncoding error:&writeErr];
        if (ok) {
            [self presentResultAlertWithTitle:@"Exported"
                                      message:[NSString stringWithFormat:@"Saved to:\n%@", exportPath]
                                 offerRestart:NO];
        } else {
            [self presentResultAlertWithTitle:@"Export Failed"
                                      message:(writeErr.localizedDescription ?: @"Could not write export file.")
                                 offerRestart:NO];
        }
    }]];

    [alert addAction:[UIAlertAction actionWithTitle:@"Close" style:UIAlertActionStyleCancel handler:nil]];
    [self presentAlertController:alert];
}

- (void)handleThreeFingerDoubleTap:(UITapGestureRecognizer *)recognizer {
    if (recognizer.state != UIGestureRecognizerStateEnded) {
        return;
    }

    UIViewController *topVC = IGTopViewController();
    if (!topVC || [topVC isKindOfClass:[UIAlertController class]]) {
        return;
    }

    NSString *containerName = IGContainerDocumentsDirectory().stringByDeletingLastPathComponent.lastPathComponent ?: @"Active Container";
    BOOL hasAuth = (IGCurrentAuthorizationToken().length > 0);
    NSString *subtitle = [NSString stringWithFormat:@"Container: %@\nAuth header override: %@",
                          containerName,
                          hasAuth ? @"ON" : @"OFF"];

    UIAlertController *sheet = [UIAlertController alertControllerWithTitle:@"IGTokenInjector"
                                                                   message:subtitle
                                                            preferredStyle:UIAlertControllerStyleActionSheet];

    [sheet addAction:[UIAlertAction actionWithTitle:@"Paste & Apply Session JSON"
                                              style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *action) {
        [self applyFromClipboard];
    }]];

    [sheet addAction:[UIAlertAction actionWithTitle:@"Apply Pending ig_session.json"
                                              style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *action) {
        [self applyFromPendingFile];
    }]];

    [sheet addAction:[UIAlertAction actionWithTitle:@"Inspect / Export Current Cookies"
                                              style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *action) {
        [self inspectAndExportCurrentSession];
    }]];

    if (hasAuth) {
        [sheet addAction:[UIAlertAction actionWithTitle:@"Clear Saved Authorization Header"
                                                  style:UIAlertActionStyleDestructive
                                                handler:^(UIAlertAction *action) {
            IGSetAuthorizationToken(nil);
            [self presentResultAlertWithTitle:@"Authorization Cleared"
                                      message:@"Removed the saved Authorization header override for this container."
                                 offerRestart:YES];
        }]];
    }

    [sheet addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    [self presentAlertController:sheet];
}

@end

static void IGAttachGestureToWindowIfNeeded(UIWindow *window) {
    if (!window || window.windowLevel != UIWindowLevelNormal) {
        return;
    }
    NSString *className = NSStringFromClass([window class]);
    if ([className containsString:@"TextEffects"] || [className containsString:@"RemoteKeyboard"]) {
        return;
    }
    if (objc_getAssociatedObject(window, kIGGestureAttachedKey) != nil) {
        return;
    }

    UITapGestureRecognizer *tap = [[UITapGestureRecognizer alloc] initWithTarget:[IGTokenInjectorUI sharedInstance]
                                                                          action:@selector(handleThreeFingerDoubleTap:)];
    tap.numberOfTouchesRequired = 3;
    tap.numberOfTapsRequired = 2;
    tap.cancelsTouchesInView = NO;
    tap.delaysTouchesBegan = NO;
    tap.delaysTouchesEnded = NO;
    tap.delegate = [IGTokenInjectorUI sharedInstance];

    [window addGestureRecognizer:tap];
    objc_setAssociatedObject(window, kIGGestureAttachedKey, tap, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}

#pragma mark - Logos Hooks

@interface __NSURLSessionLocal : NSURLSession
@end

%hook UIApplication

- (void)setDelegate:(id<UIApplicationDelegate>)delegate {
    // Runs after Crane and other dylibs initialize, before Instagram's AppDelegate loads auth state.
    IGRunAutoInjectionOnce();
    %orig;
}

%end

%hook UIWindow

- (void)becomeKeyWindow {
    %orig;
    IGAttachGestureToWindowIfNeeded(self);
}

- (void)makeKeyAndVisible {
    %orig;
    IGAttachGestureToWindowIfNeeded(self);
}

%end

%hook NSMutableURLRequest

- (void)setValue:(NSString *)value forHTTPHeaderField:(NSString *)field {
    if (field && [field caseInsensitiveCompare:@"Authorization"] == NSOrderedSame && value.length == 0) {
        NSString *token = IGCurrentAuthorizationToken();
        if (token.length > 0 && IGIsInstagramURL(self.URL)) {
            %orig(token, field);
            return;
        }
    }
    %orig;
}

- (void)setAllHTTPHeaderFields:(NSDictionary<NSString *, NSString *> *)headerFields {
    %orig;
    NSString *token = IGCurrentAuthorizationToken();
    if (token.length > 0 && IGIsInstagramURL(self.URL)) {
        if ([self valueForHTTPHeaderField:@"Authorization"].length == 0) {
            [self setValue:token forHTTPHeaderField:@"Authorization"];
        }
    }
}

%end

%hook NSURLSession

- (NSURLSessionDataTask *)dataTaskWithRequest:(NSURLRequest *)request {
    return %orig(IGRequestWithInjectedAuthorization(request));
}

- (NSURLSessionDataTask *)dataTaskWithRequest:(NSURLRequest *)request
                            completionHandler:(void (^)(NSData *data, NSURLResponse *response, NSError *error))completionHandler {
    return %orig(IGRequestWithInjectedAuthorization(request), completionHandler);
}

- (NSURLSessionUploadTask *)uploadTaskWithRequest:(NSURLRequest *)request fromData:(NSData *)bodyData {
    return %orig(IGRequestWithInjectedAuthorization(request), bodyData);
}

- (NSURLSessionUploadTask *)uploadTaskWithRequest:(NSURLRequest *)request
                                         fromData:(NSData *)bodyData
                                completionHandler:(void (^)(NSData *data, NSURLResponse *response, NSError *error))completionHandler {
    return %orig(IGRequestWithInjectedAuthorization(request), bodyData, completionHandler);
}

- (NSURLSessionUploadTask *)uploadTaskWithRequest:(NSURLRequest *)request fromFile:(NSURL *)fileURL {
    return %orig(IGRequestWithInjectedAuthorization(request), fileURL);
}

- (NSURLSessionUploadTask *)uploadTaskWithRequest:(NSURLRequest *)request
                                         fromFile:(NSURL *)fileURL
                                completionHandler:(void (^)(NSData *data, NSURLResponse *response, NSError *error))completionHandler {
    return %orig(IGRequestWithInjectedAuthorization(request), fileURL, completionHandler);
}

- (NSURLSessionDownloadTask *)downloadTaskWithRequest:(NSURLRequest *)request {
    return %orig(IGRequestWithInjectedAuthorization(request));
}

- (NSURLSessionDownloadTask *)downloadTaskWithRequest:(NSURLRequest *)request
                                    completionHandler:(void (^)(NSURL *location, NSURLResponse *response, NSError *error))completionHandler {
    return %orig(IGRequestWithInjectedAuthorization(request), completionHandler);
}

%end

%group SessionLocalHooks

%hook __NSURLSessionLocal

- (NSURLSessionDataTask *)dataTaskWithRequest:(NSURLRequest *)request {
    return %orig(IGRequestWithInjectedAuthorization(request));
}

- (NSURLSessionDataTask *)dataTaskWithRequest:(NSURLRequest *)request
                            completionHandler:(void (^)(NSData *data, NSURLResponse *response, NSError *error))completionHandler {
    return %orig(IGRequestWithInjectedAuthorization(request), completionHandler);
}

- (NSURLSessionUploadTask *)uploadTaskWithRequest:(NSURLRequest *)request fromData:(NSData *)bodyData {
    return %orig(IGRequestWithInjectedAuthorization(request), bodyData);
}

- (NSURLSessionUploadTask *)uploadTaskWithRequest:(NSURLRequest *)request
                                         fromData:(NSData *)bodyData
                                completionHandler:(void (^)(NSData *data, NSURLResponse *response, NSError *error))completionHandler {
    return %orig(IGRequestWithInjectedAuthorization(request), bodyData, completionHandler);
}

- (NSURLSessionUploadTask *)uploadTaskWithRequest:(NSURLRequest *)request fromFile:(NSURL *)fileURL {
    return %orig(IGRequestWithInjectedAuthorization(request), fileURL);
}

- (NSURLSessionUploadTask *)uploadTaskWithRequest:(NSURLRequest *)request
                                         fromFile:(NSURL *)fileURL
                                completionHandler:(void (^)(NSData *data, NSURLResponse *response, NSError *error))completionHandler {
    return %orig(IGRequestWithInjectedAuthorization(request), fileURL, completionHandler);
}

- (NSURLSessionDownloadTask *)downloadTaskWithRequest:(NSURLRequest *)request {
    return %orig(IGRequestWithInjectedAuthorization(request));
}

- (NSURLSessionDownloadTask *)downloadTaskWithRequest:(NSURLRequest *)request
                                    completionHandler:(void (^)(NSURL *location, NSURLResponse *response, NSError *error))completionHandler {
    return %orig(IGRequestWithInjectedAuthorization(request), completionHandler);
}

%end

%end

%ctor {
    %init;
    if (objc_getClass("__NSURLSessionLocal") != nil) {
        %init(SessionLocalHooks);
    }

    [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidFinishLaunchingNotification
                                                      object:nil
                                                       queue:[NSOperationQueue mainQueue]
                                                  usingBlock:^(NSNotification *note) {
        IGRunAutoInjectionOnce();
        IGAttachGestureToWindowIfNeeded(IGFindKeyWindow());
    }];
}
