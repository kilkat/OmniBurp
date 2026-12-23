package com.omniburp.code;

import java.util.List;

/**
 * Something worth knowing in a piece of code.
 *
 * @param type     route, host, secret, sink, message, access, danger, comment, script or sourcemap
 * @param severity how much attention it deserves: high, medium, low or info. A pattern match is a lead, never a finding.
 * @param endLine  where the detected code ends; {@code endColumn} is the first column after it
 * @param match    the detected code itself as it appears in {@code snippet}, credentials hidden
 * @param value    the route, host, credential … itself
 * @param method   HTTP method of a route when the code shows it, else null
 * @param params   parameter names seen next to a route
 */
public record CodeHit(String type, String title, String severity, String fileId, String file, int line, int column, int endLine, int endColumn, String snippet, String match, String value,
                      String method, List<String> params) {}
