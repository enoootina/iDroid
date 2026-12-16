// SPDX-License-Identifier: GPL-3.0-or-later
package com.asoft.ios;

import org.junit.Test;

public final class LocalTests {
    @Test public void panelProfiles() throws Exception { FoldTest.main(new String[0]); }
    @Test public void touchMapping() throws Exception { ViewportTest.main(new String[0]); }
    @Test public void reportPrivacy() throws Exception { ReportTest.main(new String[0]); }
    @Test public void displayState() throws Exception { DisplayStateTest.main(new String[0]); }
    @Test public void networkState() throws Exception { NetworkTest.main(new String[0]); }
    @Test public void serviceState() throws Exception { JobsTest.main(new String[0]); }
}
