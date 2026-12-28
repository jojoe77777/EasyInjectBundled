package com.easyinject;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class MacInstallerTest {
    @Test
    void recognizesMacOnly() {
        assertTrue(MacInstaller.isMac("Mac OS X"));
        assertTrue(MacInstaller.isMac("macOS"));
        assertFalse(MacInstaller.isMac("Windows 11"));
        assertFalse(MacInstaller.isMac("Linux"));
        assertFalse(MacInstaller.isMac(null));
    }
}
