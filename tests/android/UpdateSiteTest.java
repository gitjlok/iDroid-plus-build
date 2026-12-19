// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

public class UpdateSiteTest {
    public static void main(String[] args) {
        // The tag in the address a redirect gives.
        if (!"https://hmascs.github.io/iDroid-plus/".equals(UpdateSite.WEBSITE)
                || !"https://idroid.run/".equals(UpdateSite.UPSTREAM_WEBSITE)
                || !"tiann/iDroid".equals(UpdateSite.UPSTREAM_REPO))
            throw new AssertionError("project and upstream links");
        String page = "https://github.com/hmascs/iDroid-plus/releases/tag/";
        if (!"v0.9".equals(UpdateSite.tagOf(page + "v0.9"))) throw new AssertionError();
        if (!"v0.9".equals(UpdateSite.tagOf(page + "v0.9?foo=bar#x"))) throw new AssertionError();
        if (!"v0.9".equals(UpdateSite.tagOf("/hmascs/iDroid-plus/releases/tag/v0.9"))) throw new AssertionError();
        if (!"v0.10".equals(UpdateSite.tagOf(page + "v0.10/"))) throw new AssertionError();
        for (String none : new String[] {null, "", "https://github.com/hmascs/iDroid-plus/releases", page,
                "https://github.com/other/iDroid/releases/tag/v0.9",
                "https://github.com/tiann/iDroid/releases/tag/v0.9",
                "https://github.com/hmascs/iDroid-plus/releases/latest"})
            if (UpdateSite.tagOf(none) != null) throw new AssertionError(none);

        // A redirect must name this release page, not merely contain its address.
        String[] valid = {page + "a/b", page + "a/b/#notes?x=1", page + "v0.9#notes?x=1",
                "https://GITHUB.COM/hmascs/iDroid-plus/releases/tag/v0.9",
                "https://github.com:443/hmascs/iDroid-plus/releases/tag/v0.9"};
        String[] tags = {"a/b", "a/b", "v0.9", "v0.9", "v0.9"};
        for (int i = 0; i < valid.length; i++)
            if (!tags[i].equals(UpdateSite.tagOf(valid[i]))) throw new AssertionError(valid[i]);
        for (String none : new String[] {
                "https://example.invalid/?next=" + page + "v0.9",
                "https://example.invalid/#" + page + "v0.9",
                "https://github.com/other/repo?next=" + page + "v0.9",
                "//example.invalid/" + page + "v0.9",
                "//github.com/hmascs/iDroid-plus/releases/tag/v0.9",
                "///hmascs/iDroid-plus/releases/tag/v0.9",
                "http://github.com/hmascs/iDroid-plus/releases/tag/v0.9",
                "https://user@github.com/hmascs/iDroid-plus/releases/tag/v0.9",
                "https://github.com:8443/hmascs/iDroid-plus/releases/tag/v0.9",
                "https://github.com.example.invalid/hmascs/iDroid-plus/releases/tag/v0.9",
                "https://g\u0131thub.com/hmascs/iDroid-plus/releases/tag/v0.9",
                "https://g\u0130thub.com:443/hmascs/iDroid-plus/releases/tag/v0.9",
                page + "v 0.9", page + "v0.9%", page + "../v0.9",
                page + "%2e%2e/v0.9", page + "a//b", page + "%2f", page + "/"})
            if (UpdateSite.tagOf(none) != null) throw new AssertionError(none);

        // Versions as the API's tags and release names gave them.
        if (!"0.9".equals(UpdateSite.versionOfTag("v0.9")) || !"0.10".equals(UpdateSite.versionOfTag("V0.10"))
                || !"0.9".equals(UpdateSite.versionOfTag("0.9")) || UpdateSite.versionOfTag(null) != null)
            throw new AssertionError();
        if (!"0.9-86-gb8ea481".equals(UpdateSite.versionOfTitle("iDroid beta 0.9-86-gb8ea481"))
                || !"1.0".equals(UpdateSite.versionOfTitle("iDroid beta v1.0"))
                || !"".equals(UpdateSite.versionOfTitle(null)) || !"".equals(UpdateSite.versionOfTitle("  ")))
            throw new AssertionError();

        // Addresses by the workflow's naming, each an APK that can be asked for.
        String site = "https://github.com/hmascs/iDroid-plus/releases/";
        if (!UpdateSite.asset("v0.9").equals(site + "download/v0.9/iDroid-plus-0.9.apk"))
            throw new AssertionError(UpdateSite.asset("v0.9"));
        if (!UpdateSite.asset("v0.10").equals(site + "download/v0.10/iDroid-plus-0.10.apk"))
            throw new AssertionError(UpdateSite.asset("v0.10"));
        if (!UpdateSite.asset(UpdateSite.BETA_TAG).equals(site + "download/beta/iDroid-plus-beta.apk"))
            throw new AssertionError(UpdateSite.asset(UpdateSite.BETA_TAG));
        if (!UpdateSite.asset("a/b").equals(site + "download/a/b/iDroid-plus-a-b.apk")) throw new AssertionError();
        if (!UpdateSite.page("v0.9").equals(page + "v0.9") || !UpdateSite.isPage(page + "v0.9", "v0.9")
                || UpdateSite.isPage(page + "v0.9", "v0.8") || UpdateSite.isPage(null, "v0.9"))
            throw new AssertionError();
        if (!UpdateSite.latest().equals(site + "latest") || !UpdateSite.feed().equals("https://github.com/hmascs/iDroid-plus/releases.atom"))
            throw new AssertionError();
        System.out.println("UpdateSite OK");
    }
}
