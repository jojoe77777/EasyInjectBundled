#pragma once
#include "installer_texts.h"
#include <functional>

// Asks before anything is excluded. Returns false if the user wants to stop the installation.
inline bool allowInDefender(const InstallerTexts::Brand& brand, const std::filesystem::path& folder,
                            const std::function<bool()>& add, const std::function<bool()>& isPresent) {
    using namespace InstallerTexts;
    bool isManual = false;
    for (;;) {
        switch (InstallerWindow::show(isManual ? defenderManual(brand, folder) : defender(brand, folder))) {
        case AddExclusions:
        case TryAgain:
            if (add()) return true;
            isManual = true;
            break;
        case ExclusionsAdded:
            if (!isPresent()) InstallerWindow::show(defenderUnknown(brand));
            return true;
        case Skip:
            if (InstallerWindow::show(defenderSkip(brand)) == Continue) return true;
            break;
        default: return false;
        }
    }
}
