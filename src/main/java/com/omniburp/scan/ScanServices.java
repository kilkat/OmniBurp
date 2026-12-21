package com.omniburp.scan;

import com.omniburp.collect.ApiRepository;
import com.omniburp.idor.IdorEngine;
import com.omniburp.net.HttpSender;
import com.omniburp.settings.AppSettings;
import com.omniburp.tools.Toolchain;

/** Shared services available to every check. */
public record ScanServices(ApiRepository repo, AppSettings settings, Toolchain toolchain, HttpSender sender, IdorEngine idor) {}
