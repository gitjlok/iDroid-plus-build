// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <string_view>

namespace idroid::store_net {

// Fixed executable names for status-only logging. This list never controls
// network routing or request handling.
inline bool store_client(std::string_view path) {
  return path.ends_with("/AppStore.app/AppStore") || path.ends_with("/appstored") ||
         path.ends_with("/itunesstored") || path.ends_with("/amsaccountsd") ||
         path.ends_with("/jetpackassetd");
}

inline bool installer(std::string_view path) {
  return path.ends_with("/installd") || path.ends_with("/installcoordinationd") ||
         path.ends_with("/com.apple.MobileInstallationHelperService");
}

inline bool observed(std::string_view path) {
  return store_client(path) || path.ends_with("/Preferences.app/Preferences") ||
         path.ends_with("/accountsd") || path.ends_with("/appleaccountd") ||
         path.ends_with("/appleidsetupd") || path.ends_with("/akd") ||
         path.ends_with("/amsengagementd") || path.ends_with("/storekitd") ||
         path.ends_with("/nsurlsessiond");
}

}  // namespace idroid::store_net
