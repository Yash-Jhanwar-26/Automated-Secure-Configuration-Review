#!/usr/bin/env bash
# ============================================================
# CIS Google Android Benchmark
# Version: v1.6.0
# Secure Configuration Review (SCR) Audit Script
# NOTE: Mobile device audits are performed via MDM or manual inspection
# All 82 test cases extracted from official CIS Benchmark PDF
# ============================================================

BENCHMARK="CIS Google Android Benchmark"
VERSION="v1.6.0"
MANUAL=0; TOTAL=0
declare -a RESULTS

_je() { local s="${1:0:500}"; s="${s//\\/\\\\}"; s="${s//"/\\"}"
        s="${s//$'\n'/ }"; printf '"%s"' "$s"; }

add_check() {
    local id="$1" title="$2" level="$3" audit="$4" remediation="$5"
    TOTAL=$((TOTAL+1)); MANUAL=$((MANUAL+1))
    RESULTS+=("{"id":"$id","title":$(_je "$title"),"level":$level,"assessment":"Manual","status":"MANUAL","audit":$(_je "$audit"),"remediation":$(_je "$remediation")}")
}

# ============================================================
# MOBILE DEVICE COMPLIANCE CHECKS (MDM-BASED)
# ============================================================

# === Section 1.1 ===
add_check "1.1" "Ensure device firmware is up to date" 1 "To verify that your device is updated to the most recent firmware version: 1. Open phone's Settings app. 2. Tap System. 3. Tap Advanced. 4. Tap System update. 5. Verify that the Android Security patch" "Follow the below steps to check and update the device security patch level: 1. Open phone's Settings app. 2. Tap System. 3. Tap Advanced. 4. Tap System Updates. 5. Tap Check for update. 6. Apply the u"

# === Section 1.2 ===
add_check "1.2" "Ensure 'Screen Lock' is set to 'Enabled'" 1 "Verify that a Pattern, PIN or Password has been set for the device: 1. Tap Settings. 2. Tap Security. 3. Verify that Screen lock has Pattern, PIN or Password underneath the text." "To configure a Pattern, PIN or Password for the device: 1. Tap Settings. 2. Tap Security. 3. Tap Screen Lock. 4. Tap Pattern, PIN or Password. 5. Enter a complex Pattern, PIN or Password. 6. Tap Conti"

# === Section 1.4 ===
add_check "1.4" "Ensure 'Automatically Lock' is set to 'Immediately'" 1 "Follow the below steps and verify that Automatically Look is set to Immediately: 1. Open phone's Settings app. 2. Tap Security. 3. Tap the Gear icon next to Screen lock. 4. Verify that Automatically l" "Follow the below steps and set Automatically Lock to Immediately: 1. Open phone's Settings app. 2. Tap Security. 3. Tap the Gear icon next to Screen lock. 4. Tap Automatically lock. 5. Tap Immediately"

# === Section 1.5 ===
add_check "1.5" "Ensure 'Power button instantly locks' is set to 'Enabled'" 1 "Follow the below steps and verify that Power button instantly locks is Enabled: 1. Open phone's Settings app. 2. Tap Security. 3. Tap the Gear icon next to Screen lock. 4. Verify that Power button ins" "Follow the below steps to enable the Power button instantly locks setting: 1. Open phone's Settings app. 2. Tap Security. 3. Tap the Gear icon next to Screen lock. 4. Toggle Power button instantly loc"

# === Section 1.6 ===
add_check "1.6" "Ensure 'Lock Screen Message' is configured" 1 "Follow the below steps and verify that Lock screen message is set: 1. Open phone's Settings app. 2. Tap Display. 3. Tap Advanced. 4. Tap Lock screen display. 5. Tap Lock screen message. 6. Verify that" "Follow the below steps to set up a Lock screen message: 1. Open phone's Settings app. 2. Tap Display. 3. Tap Advanced. 4. Tap Lock screen display. 5. Tap Lock screen message. 6. Write your message and"

# === Section 1.7 ===
add_check "1.7" "Do not connect to untrusted Wi-Fi networks" 2 "Follow the below steps to verify that Wi-Fi is either disabled or not connected to an untrusted network: 1. Open phone's Settings app. 2. Tap Network & internet. 3. Verify that the Wi-Fi switch is in " "Follow the below steps to disable Wi-Fi or connect to a trusted network: 1. Open phone's Settings app. 2. Tap Network & internet. 3. Toggle Wi-Fi setting to the Off position or connect to a trusted ne"

# === Section 1.8 ===
add_check "1.8" "Ensure 'Show passwords' is set to 'Disabled'" 2 "Follow the below steps to verify Show passwords is set to Disabled: 1. Open phone's Settings app. 2. Tap Privacy. 3. Verify that Show passwords slider is OFF." "Follow the below steps to disable Show passwords: 1. Open phone's Settings app. 2. Tap Privacy. 3. Toggle Show passwords to OFF position."

# === Section 1.9 ===
add_check "1.9" "Ensure 'Developer Options' is set to 'Disabled'" 1 "Follow the below steps to verify that Developer Options is Disabled: 1. Open phone's Settings app. 2. Tap System. 3. Tap Advanced. 4. Tap Developer options. 5. Verify that it is OFF." "Follow the below steps to disable Developer Options: 1. Open phone's Settings app. 2. Tap System. 3. Tap Advanced. 4. Tap Developer options. 5. Toggle it to OFF position."

# === Section 1.10 ===
add_check "1.10" "Ensure 'Install unknown apps' is set to 'Disabled'" 1 "Follow the below steps to verify that Install unknown apps is Disabled: 1. Open phone's Settings app. 2. Tap Apps & notifications. 3. Tap Advanced. 4. Tap Special app access. 5. Tap Install unknown ap" "Follow the below steps to disable Install unknown apps: 1. Open phone's Settings app. 2. Tap Apps & notifications. 3. Tap Advanced. 4. Tap Special app access. 5. Tap Install unknown apps. 6. Tap any a"

# === Section 1.11 ===
add_check "1.11" "Do not root a user device" 1 "Identifying a rooted device is not straightforward. You may need to install a terminal or root checker app to detect rooted devices. Alternatively, the device manufacturer may provide documentation de" "Follow your device manufacturer documentation to completely un-root a user device."

# === Section 1.12 ===
add_check "1.12" "Ensure 'Smart Lock' is set to 'Disabled'" 2 "Follow the below steps to verify that Smart Lock is Disabled: 1. Open phone's Settings app. 2. Tap Security. 3. Tap Advanced. 4. Tap Trust agents. 5. Verify that Smart Lock (Google) is OFF." "Follow the below steps to disable Smart Lock: 1. Open phone's Settings app. 2. Tap Security. 3. Tap Advanced. 4. Tap Trust agents. 5. Toggle Smart Lock (Google) to OFF position."

# === Section 1.13 ===
add_check "1.13" "Ensure 'Find My Device' is set to 'Enabled'" 2 "Follow the below steps to verify that Find My Device is Enabled: 1. Open phone's Settings app. 2. Tap Security. 3. Verify that the Find My Device is ON." "Follow the below steps to enable Find My Device: 1. Open phone's Settings app. 2. Tap Security. 3. Tap Find My Device. 4. Toggle slider to the ON position."

# === Section 1.14 ===
add_check "1.14" "Ensure 'Use network-provided time' and 'Use networkprovided time zone' are set to 'Enabled'" 1 "Follow the below steps to verify that Use network-provided time and Use networkprovided time zone setting is Enabled: 1. Open phone's Settings app. 2. Tap System. 3. Tap Date & time. 4. Verify that Us" "Follow the below steps to enable Use network-provided time and Use networkprovided time zone settings: 1. Open phone's Settings app. 2. Tap System. 3. Tap Date & time. 4. Toggle Use network-provided t"

# === Section 1.15 ===
add_check "1.15" "Ensure 'Remotely locate this device' is set to 'Enabled'" 1 "Follow the below steps to verify that Remotely locate this device setting is Enabled: 1. Open phone's Settings app. 2. Tap Google. 3. Tap Security. 4. Tap Find My Device. 5. Verify that Remotely locat" "Follow the below steps to enable Remotely locate this device: 1. Open phone's Settings app. 2. Tap Google. 3. Tap Security. 4. Tap Find My Device. 5. Toggle Remotely locate this device setting to ON p"

# === Section 1.16 ===
add_check "1.16" "Ensure 'Allow remote lock and erase' is set to 'Enabled'" 1 "Follow the below steps to verify that Allow remote lock and erase setting is Enabled: 1. Open phone's Settings app. 2. Tap Security. 3. Tap Device admin apps. 4. Verify that Find My Device is Enabled " "Follow the below steps to enable Allow remote lock and erase: 1. Open phone's Settings app. 2. Tap Security. 3. Tap Device admin apps. 4. Tap Find My Device toggle. 5. Tap Activate this device."

# === Section 1.17 ===
add_check "1.17" "Ensure 'Scan device for security threats' is set to 'Enabled'" 1 "Follow the below steps to verify that Scan device for security threats setting is Enabled: 1. Open phone's Settings app. 2. Tap Google. 3. Tap Security. 4. Tap Google Play Protect. 5. Tap Settings Gea" "Follow the below steps to enable Scan device for security threats: 1. Open phone's Settings app. 2. Tap Google. 3. Tap Security. 4. Tap Google Play Protect. 5. Tap Settings Gear icon. 6. Toggle Scan d"

# === Section 1.18 ===
add_check "1.18" "Ensure 'Improve harmful app detection' is set to 'Enabled'" 1 "Follow the below steps to verify that Improve harmful app detection setting is Enabled: 1. Open phone's Settings app. 2. Tap Google. 3. Tap Security. 4. Tap Google Play Protect. 5. Verify that Improve" "Follow the below steps to enable Improve harmful app detection: 1. Open phone's Settings app. 2. Tap Google. 3. Tap Security. 4. Tap Google Play Protect. 5. Toggle Improve harmful app detection settin"

# === Section 1.20 ===
add_check "1.20" "Ensure 'Screen timeout' is set to '2 minutes'" 1 "Follow the below steps to verify that Screen timeout setting is set to 2 minute: 1. Open phone's Settings app. 2. Tap Display. 3. Tap Advanced. 4. Verify that Screen timeout is set to 2 minutes." "Follow the below steps to set Screen timeout setting to 2 minutes: 1. Open phone's Settings app. 2. Tap Display. 3. Tap Advanced. 4. Tap Screen timeout. 5. Tap on time duration of 2 minutes."

# === Section 1.21 ===
add_check "1.21" "Ensure 'Wi-Fi assistant' is set to 'Disabled'" 1 "Follow the below steps to verify that Wi-Fi assistant is Disabled: 1. Open phone's Settings app. 2. Tap Google. 3. Tap Networking. 4. Verify that Wi-Fi assistant is turned OFF." "Follow the below steps to disable Wi-Fi assistant: 1. Open phone's Settings app. 2. Tap Google. 3. Tap Networking. 4. Toggle Wi-Fi assistant to OFF position."

# === Section 1.22 ===
add_check "1.22" "Keep device Apps up to date" 1 "Follow the below steps to verify that Apps are up to date: 1. Tap/slide up Launcher. 2. Launch Play Store App in the App drawer. 3. Tap Menu. 4. Tap My apps & Games. 5. Verify that all apps are up to " "Follow the below steps to update all Apps: 1. Tap/slide up Launcher. 2. Launch Play Store App in the App drawer. 3. Tap Menu. 4. Tap My apps & Games. 5. If there are any updates pending, then tap Upda"

# === Section 1.23 ===
add_check "1.23" "Ensure 'Add users from lock screen' is set to 'Disabled'" 1 "Follow the below steps to verify that Add users from lock screen setting is Disabled: 1. Open phone's Settings app. 2. Tap System. 3. Tap Advanced. 4. Tap Multiple users. 5. Verify that Add users from" "Follow the below steps to disable Add users from lock screen setting: 1. Open phone's Settings app. 2. Tap System. 3. Tap Advanced. 4. Tap Multiple users. 5. Toggle Add users from lock screen setting "

# === Section 1.24 ===
add_check "1.24" "Ensure 'Guest profiles' do not exist" 1 "Follow the below steps to verify that the Guest profile do not exist: 1. Open phone's Settings app. 2. Tap System. 3. Tap Advanced. 4. Tap Multiple users. 5. Verify that Guests is grayed out." "Follow the below steps remove the Guest profile: 1. Open Quick Settings drawer. 2. Tap the Profile icon. 3. Switch to Guest profile. 4. Open Quick Settings drawer. 5. Tap Remove guest. 6. Confirm remo"

# === Section 1.25 ===
add_check "1.25" "Review app permissions periodically" 1 "Follow the below steps to review app permissions: 1. Open phone's Settings app. 2. Tap Apps & notifications. 3. Tap See all apps. 4. Tap on each permission and review the apps that have them." "Follow the below steps to set app permissions appropriately: 1. Open phone's Settings app. 2. Tap Apps & notifications. 3. Tap App permissions. 4. Tap on each permission and review the apps that have "

# === Section 1.26 ===
add_check "1.26" "Ensure 'Bluetooth' Pairing is Configured" 1 "Verify that Bluetooth is configured according to site policies: 1. Open phone's Settings app. 2. Tap Connected Devices. 3. Tap Connection Preferences. 4. Tap Bluetooth. 5. Verify that Bluetooth is tur" "Follow the below steps to disable Bluetooth: 1. Open phone's Settings app. 2. Tap Connected Devices. 3. Tap Connection Preferences. 4. Tap Bluetooth. 5. Toggle Bluetooth setting to OFF position."

# === Section 1.27 ===
add_check "1.27" "Ensure that no 3rd party keyboards are installed" 1 "Verify that no 3rd Party keyboards are installed: 1. Open phone's Settings app. 2. Tap Apps & Notifications. 3. Tap See All Apps. 4. Review the list of installed apps and verify that no 3rd party keyb" "Follow the below steps to uninstall 3rd party keyboards: 1. Open phone's Settings app. 2. Tap Apps & Notifications. 3. Tap See All Apps. 4. Review the list of installed apps and remove any 3rd party k"

# === Section 1.28 ===
add_check "1.28" "Review existing user profiles periodically" 1 "Review the list of user profiles. Follow the below steps to view the list of profile that exist: 1. Open phone's Settings app. 2. Tap System. 3. Tap Advanced. 4. Tap Multiple users. 5. Review the list" ""

# === Section 2.1 ===
add_check "2.1" "Ensure 'Lock screen' is set to 'Don't show notifications at all'" 1 "To verify notifications on the lock screen are not shown: 1. Open phone's Settings app. 2. Tap Apps & notifications. 3. Tap Notifications. 4. Tap Advanced. 5. Tap Lock Screen. 6. Verify that Lock Scre" "Follow these steps to set the lock screen to show no notifications: 1. Open phone's Settings app. 2. Tap Apps & notifications. 3. Tap Notifications. 4. Tap Advanced. 5. Tap Lock Screen. 6. Tap Lock Sc"

# === Section 2.2 ===
add_check "2.2" "Ensure 'Back up to Google Drive' is 'Disabled'" 2 "Follow the below steps to verify Back up to Google Drive is Disabled: 1. Open phone's Settings app. 2. Tap System. 3. Tap Advanced. 4. Tap Backup. 5. Verify that Back up to Google Drive is OFF." "Follow the below steps to disable Back up to Google Drive: 1. Open phone's Settings app. 2. Tap System. 3. Tap Advanced. 4. Tap Backup. 5. Tap Back up to Google Drive. 6. Toggle it to OFF position. 7."

# === Section 2.3 ===
add_check "2.3" "Ensure 'Web and App Activity' is set to 'Disabled'" 1 "Follow the below steps to verify that Web & App Activity setting is Disabled: 1. Open phone's Settings app. 2. Tap Privacy. 3. Tap Advanced. 4. Tap Activity Controls. 5. Verify that Web & App Activity" "Follow the below steps to disable Web & App Activity setting: 1. Open phone's Settings app. 2. Tap Privacy. 3. Tap Advanced. 4. Tap Activity Controls. 5. Toggle Web & App Activity setting to OFF posit"

# === Section 2.4 ===
add_check "2.4" "Ensure 'Device Information' is set to 'Disabled'" 1 "Follow the below steps to verify that Device Information setting is Disabled: 1. Tap Settings Gear Icon. 2. Tap Privacy. 3. Tap Advanced. 4. Tap Activity Controls. 5. Verify that Device Information se" "Follow the below steps to disable Device Information setting: 1. Open phone's Settings app. 2. Tap Privacy. 3. Tap Advanced. 4. Tap Activity Controls. 5. Toggle Device Information setting to OFF posit"

# === Section 2.5 ===
add_check "2.5" "Ensure 'Voice & Audio Activity' is set to 'Disabled'" 1 "Follow the below steps to verify that Voice & Audio Activity setting is Disabled: 1. Open phone's Settings app. 2. Tap Privacy. 3. Tap Advanced. 4. Tap Activity Controls. 5. Verify that Voice & Audio " "Follow the below steps to disable Voice & Audio Activity setting: 1. Open phone's Settings app. 2. Tap Privacy. 3. Tap Advanced. 4. Tap Activity Controls. 5. Toggle Voice & Audio Activity setting to O"

# === Section 2.6 ===
add_check "2.6" "Ensure 'YouTube Search History' is set to 'Disabled'" 1 "Follow the below steps to verify that YouTube Search History setting is Disabled: 1. Open phone's Settings app. 2. Tap Privacy. 3. Tap Advanced. 4. Tap Activity Controls. 5. Verify that YouTube Search" "Follow the below steps to disable YouTube Search History setting: 1. Open phone's Settings app. 2. Tap Privacy. 3. Tap Advanced. 4. Tap Activity Controls. 5. Toggle YouTube Search History setting to O"

# === Section 2.7 ===
add_check "2.7" "Ensure 'YouTube Watch History' is set to 'Disabled'" 1 "Follow the below steps to verify that YouTube Watch History setting is Disabled: 1. Open phone's Settings app. 2. Tap Privacy. 3. Tap Advanced. 4. Tap Activity Controls. 5. Verify that YouTube Watch H" "Follow the below steps to disable YouTube Watch History setting: 1. Open phone's Settings app. 2. Tap Privacy. 3. Tap Advanced. 4. Tap Activity Controls. 5. Toggle YouTube Watch History setting to OFF"

# === Section 2.8 ===
add_check "2.8" "Ensure 'Google Location History' is set to 'Disabled'" 1 "Follow the below steps to verify that Google Location History setting is Disabled: 1. Open phone's Settings app. 2. Tap Privacy. 3. Tap Advanced. 4. Tap Activity Controls. 5. Verify that Google Locati" "Follow the below steps to disable Google Location History setting: 1. Open phone's Settings app. 2. Tap Privacy. 3. Tap Advanced. 4. Tap Activity Controls. 5. Toggle Google Location History setting to"

# === Section 2.9 ===
add_check "2.9" "Ensure 'Opt out of Ads Personalization' is set to 'Enabled'" 1 "Follow the below steps to verify that Opt out of Ads Personalization setting is Enabled: 1. Open phone's Settings app. 2. Tap Google. 3. Tap Ads. 4. Verify that Opt out of Ads Personalization setting " "Follow the below steps to enable Opt out of Ads Personalization setting: 1. Open phone's Settings app. 2. Tap Google. 3. Tap Ads. 4. Toggle Opt out of Ads Personalization setting to ON position."

# === Section 2.10 ===
add_check "2.10" "Ensure 'Wi-Fi scanning' Is 'Disabled'" 1 "Follow the below steps to verify that Wi-Fi assistant is Disabled: 1. Open phone's Settings app. 2. Tap Location. 3. Tap Location services. 4. Tap Wi-Fi scanning. 5. Verify that Wi-Fi scanning is turn" "Follow the below steps to disable Wi-Fi assistant: 1. Open phone's Settings app. 2. Tap Location. 3. Tap Location services. 4. Tap Wi-Fi scanning. 5. Toggle Wi-Fi scanning to OFF position."

# === Section 2.11 ===
add_check "2.11" "Ensure 'Bluetiooth' scanning' Is 'Disabled'" 1 "Follow the below steps to verify that Wi-Fi assistant is Disabled: 1. Open phone's Settings app. 2. Tap Location. 3. Tap Location services. 4. Tap Bluetooth scanning. 5. Verify that Bluetooth scanning" "Follow the below steps to disable Wi-Fi assistant: 1. Open phone's Settings app. 2. Tap Location. 3. Tap Location services. 4. Tap Bluetooth scanning. 5. Toggle Bluetooth scanning to OFF position."

# === Section 3.1 ===
add_check "3.1" "Ensure 'Microphone' is set to 'Enabled'" 1 "Follow the below steps to verify that Microphone is Enabled: 1. Tap Chrome Icon. 2. Tap Menu Icon. 3. Tap Settings. 4. Tap Site settings. 5. Verify that Microphone displays Ask first." "Follow the below steps to Enable the Microphone permission request: 1. Tap Chrome Icon. 2. Tap Menu Icon. 3. Tap Settings. 4. Tap Site settings. 5. Tap Microphone. 6. Toggle to the ON position."

# === Section 3.2 ===
add_check "3.2" "Ensure 'Location' is set to 'Enabled'" 1 "Follow the below steps to verify that Location is Enabled: 1. Tap Chrome Icon. 2. Tap Menu Icon. 3. Tap Settings. 4. Tap Site settings. 5. Verify that Location displays Ask first." "Follow the below steps to Enable the Location permission request: 1. Tap Chrome Icon. 2. Tap Menu Icon. 3. Tap Settings. 4. Tap Site settings. 5. Tap Location. 6. Toggle to the ON position."

# === Section 3.3 ===
add_check "3.3" "Ensure 'Allow third-party cookies' is set to 'Disabled'" 1 "Follow the below steps to verify that Allow third-party cookies is Disabled: 1. Tap Chrome Icon. 2. Tap Menu Icon. 3. Tap Settings. 4. Tap Site settings. 5. Verify that Allow third-party cookies displ" "Follow the below steps to Disabled the Allow third-party cookies option: 1. Tap Chrome Icon. 2. Tap Menu Icon. 3. Tap Settings. 4. Tap Site settings. 5. Tap Allow third-party cookies. 6. Uncheck the A"

# === Section 3.4 ===
add_check "3.4" "Ensure 'Safe Browsing' is set to 'Enabled'" 1 "Follow the below steps to verify that Safe Browsing is Enabled: 1. Tap Chrome Icon. 2. Tap Menu Icon. 3. Tap Settings. 4. Tap Privacy. 5. Verify that Safe Browsing checkbox is checked." "Follow the below steps to Enable the Safe Browsing feature: 1. Tap Chrome Icon. 2. Tap Menu Icon. 3. Tap Settings. 4. Tap Privacy. 5. Check the Safe Browsing checkbox."

# === Section 3.5 ===
add_check "3.5" "Ensure 'Search and URL suggestions' is set to 'Disabled'" 2 "Follow the below steps to verify that Search and URL suggestions is Disabled: 1. Tap Chrome Icon. 2. Tap Menu Icon. 3. Tap Settings. 4. Tap Privacy. 5. Verify that Search and URL suggestions checkbox " "Follow the below steps to Disable the Search and URL suggestions feature: 1. Tap Chrome Icon. 2. Tap Menu Icon. 3. Tap Settings. 4. Tap Privacy. 5. Uncheck the Search and URL suggestions checkbox."

# === Section 3.6 ===
add_check "3.6" "Ensure 'Do Not Track' is set to 'Enabled'" 2 "Follow the below steps to verify that Do Not Track is Enabled: 1. Tap Chrome Icon. 2. Tap Menu Icon. 3. Tap Settings. 4. Tap Privacy. 5. Tap Do Not Track. 6. Verify that Do Not Track toggle is on." "Follow the below steps to Enabled the Do Not Track feature: 1. Tap Chrome Icon. 2. Tap Menu Icon. 3. Tap Settings. 4. Tap Privacy. 5. Tap Do Not Track. 6. Toggle the Do Not Track to the ON position."

# === Section 1.1 ===
add_check "1.1" "Ensure device firmware is up to date" 1 "" ""

# === Section 1.2 ===
add_check "1.2" "Ensure 'Screen Lock' is set to 'Enabled'" 1 "" ""

# === Section 1.4 ===
add_check "1.4" "Ensure 'Automatically Lock' is set to 'Immediately'" 1 "" ""

# === Section 1.5 ===
add_check "1.5" "Ensure 'Power button instantly locks' is set to 'Enabled'" 1 "" ""

# === Section 1.6 ===
add_check "1.6" "Ensure 'Lock Screen Message' is configured" 1 "" ""

# === Section 1.7 ===
add_check "1.7" "Do not connect to untrusted Wi-Fi networks" 1 "" ""

# === Section 1.8 ===
add_check "1.8" "Ensure 'Show passwords' is set to 'Disabled'" 1 "" ""

# === Section 1.9 ===
add_check "1.9" "Ensure 'Developer Options' is set to 'Disabled'" 1 "" ""

# === Section 1.10 ===
add_check "1.10" "Ensure 'Install unknown apps' is set to 'Disabled'" 1 "" ""

# === Section 1.11 ===
add_check "1.11" "Do not root a user device" 1 "" ""

# === Section 1.12 ===
add_check "1.12" "Ensure 'Smart Lock' is set to 'Disabled'" 1 "" ""

# === Section 1.13 ===
add_check "1.13" "Ensure 'Find My Device' is set to 'Enabled'" 1 "" ""

# === Section 1.14 ===
add_check "1.14" "Ensure 'Use network-provided time' and 'Use networkprovided time zone' are set to 'Enabled'" 1 "" ""

# === Section 1.15 ===
add_check "1.15" "Ensure 'Remotely locate this device' is set to 'Enabled'" 1 "" ""

# === Section 1.16 ===
add_check "1.16" "Ensure 'Allow remote lock and erase' is set to 'Enabled'" 1 "" ""

# === Section 1.20 ===
add_check "1.20" "Ensure 'Screen timeout' is set to '2 minutes'" 1 "" ""

# === Section 1.21 ===
add_check "1.21" "Ensure 'Wi-Fi assistant' is set to 'Disabled'" 1 "" ""

# === Section 1.22 ===
add_check "1.22" "Keep device Apps up to date" 1 "" ""

# === Section 1.23 ===
add_check "1.23" "Ensure 'Add users from lock screen' is set to 'Disabled'" 1 "" ""

# === Section 1.24 ===
add_check "1.24" "Ensure 'Guest profiles' do not exist" 1 "" ""

# === Section 1.25 ===
add_check "1.25" "Review app permissions periodically" 1 "" ""

# === Section 1.26 ===
add_check "1.26" "Ensure 'Bluetooth' Pairing is Configured" 1 "" ""

# === Section 1.27 ===
add_check "1.27" "Ensure that no 3rd party keyboards are installed" 1 "" ""

# === Section 1.28 ===
add_check "1.28" "Review existing user profiles periodically" 1 "" ""

# === Section 2.2 ===
add_check "2.2" "Ensure 'Back up to Google Drive' is 'Disabled'" 1 "" ""

# === Section 2.3 ===
add_check "2.3" "Ensure 'Web and App Activity' is set to 'Disabled'" 1 "" ""

# === Section 2.4 ===
add_check "2.4" "Ensure 'Device Information' is set to 'Disabled'" 1 "" ""

# === Section 2.5 ===
add_check "2.5" "Ensure 'Voice & Audio Activity' is set to 'Disabled'" 1 "" ""

# === Section 2.6 ===
add_check "2.6" "Ensure 'YouTube Search History' is set to 'Disabled'" 1 "" ""

# === Section 2.7 ===
add_check "2.7" "Ensure 'YouTube Watch History' is set to 'Disabled'" 1 "" ""

# === Section 2.8 ===
add_check "2.8" "Ensure 'Google Location History' is set to 'Disabled'" 1 "" ""

# === Section 2.10 ===
add_check "2.10" "Ensure 'Wi-Fi scanning' Is 'Disabled'" 1 "" ""

# === Section 2.11 ===
add_check "2.11" "Ensure 'Bluetiooth' scanning' Is 'Disabled'" 1 "" ""

# === Section 3.1 ===
add_check "3.1" "Ensure 'Microphone' is set to 'Enabled'" 1 "" ""

# === Section 3.2 ===
add_check "3.2" "Ensure 'Location' is set to 'Enabled'" 1 "" ""

# === Section 3.3 ===
add_check "3.3" "Ensure 'Allow third-party cookies' is set to 'Disabled'" 1 "" ""

# === Section 3.4 ===
add_check "3.4" "Ensure 'Safe Browsing' is set to 'Enabled'" 1 "" ""

# === Section 3.5 ===
add_check "3.5" "Ensure 'Search and URL suggestions' is set to 'Disabled'" 1 "" ""

# === Section 3.6 ===
add_check "3.6" "Ensure 'Do Not Track' is set to 'Enabled'" 1 "" ""

echo "{"
echo "  \"benchmark\": \"$BENCHMARK\","
echo "  \"version\": \"$VERSION\","
echo "  \"date\": \"$(date -u +%Y-%m-%dT%H:%M:%SZ)\","
echo "  \"note\": \"Mobile audits require MDM access or manual device inspection\","
echo "  \"summary\": {\"total\":$TOTAL,\"manual\":$MANUAL},"
echo "  \"results\": ["
printf '%s\n' "${RESULTS[@]}" | awk 'NR>1{print prev","} {prev=$0} END{if(prev) print prev}' | sed 's/^/    /'
echo "  ]"
echo "}"
