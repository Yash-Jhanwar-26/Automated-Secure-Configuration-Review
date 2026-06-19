#!/usr/bin/env bash
# ============================================================
# CIS Apple iPadOS 26 Benchmark
# Version: v1.0.0
# Secure Configuration Review (SCR) Audit Script
# NOTE: Mobile device audits are performed via MDM or manual inspection
# All 86 test cases extracted from official CIS Benchmark PDF
# ============================================================

BENCHMARK="CIS Apple iPadOS 26 Benchmark"
VERSION="v1.0.0"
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

# === Section 2.2 ===
add_check "2.2.1.3" "Ensure \"Allow managed apps to store data in iCloud\" is set to \"Disabled\"" 1 "" ""

# === Section 3.2 ===
add_check "3.2.1.7" "Ensure \"Allow managed apps to store data in iCloud\" is set to \"Disabled\"" 1 "" ""
add_check "3.2.1.18" "Ensure \"Allow modifying cellular data app settings\" is set to \"Disabled\"" 1 "" ""
add_check "3.2.1.20" "Ensure \"Allow pairing with non-Configurator hosts\" is set to \"Disabled\"" 1 "" ""
add_check "3.2.1.23" "Ensure \"Treat AirDrop as unmanaged destination\" is set to \"Enabled\"" 1 "" ""
add_check "3.2.1.32" "Ensure \"Show Notification Center in Lock screen\" is set to \"Disabled\"" 1 "" ""

# === Section 4.8 ===
add_check "4.8" "Ensure \"Find My iPhone/iPad\" is set to \"Enabled\" on end user-owned devices" 1 "" ""

# === Section 4.10 ===
add_check "4.10" "Ensure RCS Messaging Is Enabled Instead of SMS/MMS Where Available" 1 "" ""

# === Section 2.1 ===
add_check "2.1.1" "Ensure a \"Consent Message\" has been \"Configured\"" 1 "From the Configuration Profile: 1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left window pane, click on the General tab. 4. In the right window pane, verify that under the " "1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left window pane, click on the General tab. 4. In the right window pane, under the heading Consent Message, insert an appropria"

# === Section 2.2 ===
add_check "2.2.1.4" "Ensure \"Force encrypted backups\" is set to \"Enabled\"" 1 "From the Configuration Profile: 1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left window pane, click on the Restrictions tab. 4. In the right window pane, verify that under" "1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left window pane, click on the Restrictions tab. 4. In the right window pane, under the tab Functionality, check the checkbox f"
add_check "2.2.1.11" "Ensure \"Allow Handoff\" is set to \"Disabled\"" 2 "From the Configuration Profile: 1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left window pane, click on the Restrictions tab. 4. In the right window pane, verify that under" "1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left window pane, click on the Restrictions tab. 4. In the right window pane, under the tab Functionality, uncheck the checkbox"
add_check "2.2.2.1" "Ensure \"Force fraud warning\" is set to \"Enabled\"" 1 "From the Configuration Profile: 1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left window pane, click on the Restrictions tab. 4. In the right window pane, verify that under" "1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left window pane, click on the Restrictions tab. 4. In the right window pane, under the tab Apps, check the checkbox for Force "

# === Section 2.3 ===
add_check "2.3.1" "Ensure \"Managed Safari Web Domains\" is \"Configured\"" 1 "From the Configuration Profile: 1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left window pane, click on the Domains tab. 4. In the right window pane, verify that under Mana" "From the Configuration Profile: 1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left window pane, click on the Domains tab. 4. In the right window pane, under Managed Safari W"

# === Section 2.4 ===
add_check "2.4.1" "Ensure \"Allow simple value\" is set to \"Disabled\"" 1 "From the Configuration Profile: 1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left window pane, click on the Passcode tab. 4. In the right window pane, verify that the check" "1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left window pane, click on the Passcode tab. 4. In the right window pane, uncheck the checkbox for Allow simple value. 5. Deplo"
add_check "2.4.2" "Ensure \"Require alphanumeric value\" is set to \"Enabled\"" 2 "From the Configuration Profile: 1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left window pane, click on the Passcode tab. 4. In the right window pane, verify that the check" "1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left window pane, click on the Passcode tab. 4. In the right window pane, check the checkbox for Require alphanumeric value. 5."
add_check "2.4.4" "Ensure \"Maximum Auto-Lock\" is set to \"2 minutes\" or less" 1 "From the Configuration Profile: 1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left window pane, click on the Passcode tab. 4. In the right window pane, verify that the Maxim" "1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left window pane, click on the Passcode tab. 4. In the right window pane, set the Maximum Auto-Lock to 2 minutes. 5. Deploy the"
add_check "2.4.6" "Ensure \"Maximum number of failed attempts\" is set to \"6\"" 1 "From the Configuration Profile: 1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left window pane, click on the Passcode tab. 4. In the right window pane, verify that Maximum n" "1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left window pane, click on the Passcode tab. 4. In the right window pane, set the Maximum number of failed attempts to 6. 5. De"

# === Section 2.6 ===
add_check "2.6.1" "Ensure \"VPN\" is \"Configured\"" 1 "This audit procedure cannot be accomplished with a checkbox verification. As mentioned below, a per-application VPN configuration is the preferred solution, but a system-wide VPN is also acceptable. T" "This remediation procedure cannot be accomplished with a checkbox. As mentioned below, a per-application VPN configuration is the preferred option, but a system-wide VPN is also acceptable. An appropr"

# === Section 2.7 ===
add_check "2.7.2" "Ensure \"Allow Mail Drop\" is set to \"Disabled\"" 1 "From the Configuration Profile: 1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left window pane, click on the Mail tab. 4. In the right window pane, verify that the checkbox " "From the Configuration Profile: 1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left window pane, click on the Mail tab. 4. In the right window pane, uncheck the checkbox for "

# === Section 2.9 ===
add_check "2.9.1" "Ensure External Intelligence Extensions Is Disabled" 1 "From the device, 1. Tap Settings. 2. Tap General. 3. Tap VPN & Device Management. 4. Verify that an installed configuration profile has a profile installed with the restriction External intelligence i" "Profile Method: Create or edit a configuration profile with the following information: 1. The PayloadType string is com.apple.applicationaccess 2. The key to include is allowExternalIntelligenceIntegr"
add_check "2.9.2" "Ensure Notes Summarization Is Disabled" 1 "Currently there is no specific way to verify that Notes Summarization is disabled through either Apple Configurator 2 or through the GUI." "Profile Method: Create or edit a configuration profile with the following information: 1. The PayloadType string is com.apple.applicationaccess 2. The key to include is allowNotesTranscription 3. The "
add_check "2.9.3" "Ensure Mail Summarization Is Disabled" 1 "Currently there is no specific way to verify that Mail Summarization is disabled through either Apple Configurator 2 or through the GUI." "Profile Method: Create or edit a configuration profile with the following information: 1. The PayloadType string is com.apple.applicationaccess 2. The key to include is allowMailSummary 3. The key mus"
add_check "2.9.4" "Ensure Writing Tools Is Disabled" 1 "Currently there is no specific way to verify that Writing Tools is disabled through either Apple Configurator 2 or through the GUI." "Profile Method: Create or edit a configuration profile with the following information: 1. The PayloadType string is com.apple.applicationaccess 2. The key to include is allowWritingTools 3. The key mu"

# === Section 3.2 ===
add_check "3.2.1.4" "Ensure \"Allow iCloud backup\" is set to \"Disabled\"" 1 "From the Configuration Profile: 1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left window pane, click on the Restrictions tab. 4. In the right window pane, verify that under" "1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left window pane, click on the Restrictions tab. 4. In the right window pane, under the tab Functionality, uncheck the checkbox"
add_check "3.2.1.6" "Review \"Allow iCloud Keychain\" settings" 1 "" ""
add_check "3.2.1.10" "Ensure \"Force encrypted backups\" is set to \"Enabled\"" 1 "From the Configuration Profile: 1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left window pane, click on the Restrictions tab. 4. In the right window pane, verify that under" "1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left window pane, click on the Restrictions tab. 4. In the right window pane, under the tab Functionality, check the checkbox f"
add_check "3.2.1.24" "Ensure \"Allow Handoff\" is set to \"Disabled\"" 1 "From the Configuration Profile: 1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left window pane, click on the Restrictions tab. 4. In the right window pane, verify that under" "1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left window pane, click on the Restrictions tab. 4. In the right window pane, under the tab Functionality, uncheck the checkbox"
add_check "3.2.2.1" "Ensure \"Force fraud warning\" is set to \"Enabled\"" 1 "From the Configuration Profile: 1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left window pane, click on the Restrictions tab. 4. In the right window pane, verify that under" "1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left window pane, click on the Restrictions tab. 4. In the right window pane, under the tab Apps, check the checkbox for Force "

# === Section 3.3 ===
add_check "3.3.1" "Ensure \"Managed Safari Web Domains\" is \"Configured\"" 1 "From the Configuration Profile: 1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left windowpane, click on the Domains tab. 4. In the right windowpane, verify that under Manage" "From the Configuration Profile: 1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left windowpane, click on the Domains tab. 4. In the right windowpane, under Managed Safari Web"

# === Section 3.4 ===
add_check "3.4.1" "Ensure \"Allow simple value\" is set to \"Disabled\"" 1 "From the Configuration Profile: 1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left window pane, click on the Passcode tab. 4. In the right window pane, verify that the check" "1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left window pane, click on the Passcode tab. 4. In the right window pane, uncheck the checkbox for Allow simple value. 5. Deplo"
add_check "3.4.2" "Ensure \"Require alphanumeric value\" is set to \"Enabled\"" 2 "From the Configuration Profile: 1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left window pane, click on the Passcode tab. 4. In the right window pane, verify that the check" "1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left window pane, click on the Passcode tab. 4. In the right window pane, check the checkbox for Require alphanumeric value. 5."
add_check "3.4.4" "Ensure \"Maximum Auto-Lock\" is set to \"2 minutes\" or less" 1 "From the Configuration Profile: 1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left window pane, click on the Passcode tab. 4. In the right window pane, verify that the Maxim" "1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left window pane, click on the Passcode tab. 4. In the right window pane, set the Maximum Auto-Lock to 2. 5. Deploy the Configu"
add_check "3.4.6" "Ensure \"Maximum number of failed attempts\" is set to \"6\"" 1 "From the Configuration Profile: 1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left window pane, click on the Passcode tab. 4. In the right window pane, verify that Maximum n" "1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left window pane, click on the Passcode tab. 4. In the right window pane, set the Maximum number of failed attempts to 6. 5. De"

# === Section 3.6 ===
add_check "3.6.1" "Ensure \"VPN\" is \"Configured\"" 1 "This audit procedure cannot be accomplished with a checkbox verification. As mentioned below, a per-application VPN configuration is the preferred solution, but a system-wide VPN is also acceptable. T" "This remediation procedure cannot be accomplished with a checkbox. As mentioned below, a per-application VPN configuration is the preferred solution, but a system-wide VPN is also acceptable. An appro"

# === Section 3.7 ===
add_check "3.7.2" "Ensure 'Allow Mail Drop' is set to 'Disabled'" 2 "From the Configuration Profile: 1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left windowpane, click on the Mail tab. 4. In the right windowpane, verify that the checkbox fo" "From the Configuration Profile: 1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left windowpane, click on the Mail tab. 4. In the right windowpane, uncheck the checkbox for Al"

# === Section 3.9 ===
add_check "3.9.1" "Ensure \"If Lost, Return to...\" Message is \"Configured\"" 1 "From the Configuration Profile: 1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left window pane, click on the Lock Screen Message tab. 4. In the right window pane, verify tha" "1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left window pane, click on the Lock Screen Message tab. 4. In the right window pane, in the \"If Lost, Return to...\" Message fie"

# === Section 3.10 ===
add_check "3.10.1" "Ensure External Intelligence Extensions Is Disabled" 1 "From the device, 1. Tap Settings. 2. Tap General. 3. Tap VPN & Device Management. 4. Verify that an installed configuration profile has a profile installed with the restriction External intelligence i" "Profile Method: Create or edit a configuration profile with the following information: 1. The PayloadType string is com.apple.applicationaccess 2. The key to include is allowExternalIntelligenceIntegr"
add_check "3.10.2" "Ensure Notes Summarization Is Disabled" 1 "Currently there is no specific way to verify that Notes Summarization is disabled through either Apple Configurator 2 or through the GUI." "Profile Method: Create or edit a configuration profile with the following information: 1. The PayloadType string is com.apple.applicationaccess 2. The key to include is allowNotesTranscription 3. The "
add_check "3.10.3" "Ensure Mail Summarization Is Disabled" 1 "Currently there is no specific way to verify that Mail Summarization is disabled through either Apple Configurator 2 or through the GUI." "Profile Method: Create or edit a configuration profile with the following information: 1. The PayloadType string is com.apple.applicationaccess 2. The key to include is allowMailSummary 3. The key mus"
add_check "3.10.4" "Ensure Writing Tools Is Disabled" 1 "Currently there is no specific way to verify that Writing Tools is disabled through either Apple Configurator 2 or through the GUI." "Profile Method: Create or edit a configuration profile with the following information: 1. The PayloadType string is com.apple.applicationaccess 2. The key to include is allowWritingTools 3. The key mu"

# === Section 4.1 ===
add_check "4.1.1" "Review Manage Sharing & Access" 1 "From the device: 1. Tap Settings. 2. Tap Privacy & Secuurity. 3. Tap Safety Check. 4. Tap Manage Sharing & Access. 5. Tap Continue. 6. Go through the 3 steps to review the settings. 7. Tap Done at the" "From the device: 1. Tap Settings. 2. Tap Privacy & Secuurity. 3. Tap Safety Check. 4. Tap Manage Sharing & Access. 5. Tap Continue. 6. Remove sharing from any applications or people that are outside y"
add_check "4.1.2" "Review Emergency Reset" 2 "There is no way to audit Emergency Reset since it is not a state that can be set." "From the device: 1. Tap Settings. 2. Tap Privacy & Secuurity. 3. Tap Safety Check. 4. Tap Emergency Reset. 5. Tap Start Emergency Reset. 6. Follow the onscreen instructions until the procedure is comp"
add_check "4.1.3" "Review Lockdown Mode" 2 "From the device: 1. Tap Settings. 2. Tap Privacy & Security. 3. Under Security, verify the status of Lockdown Mode." "From the device: 1. Tap Settings. 2. Tap Privacy & Security. 3. Tap Lockdown Mode. 4. Tap Turn On Lockdown Mode. 5. Tap Turn On Lockdown Mode. 6. Tap Turn On & Restart. 7. Enter the device passcode."
add_check "4.1.4" "Ensure \"App Privacy Report\" is enabled" 2 "From the device: 1. Tap Settings. 2. Tap Privacy & Security. 3. Tap App Privacy Report. 4. Verify the status of App Privacy Report." "From the device: 1. Tap Settings. 2. Tap Privacy & Security. 3. Tap the services you want to disable or modify 4. Set any/all applications to the settings for your organization's requirements"
add_check "4.1.5" "Review Airprint" 2 "From the Configuration Profile: 1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left window pane, click on the Restrictions tab. 4. In the right window pane, verify that under" "1. Open Apple Configurator. 2. Open the Configuration Profile. 3. In the left window pane, click on the Restrictions tab. 4. In the right window pane, under the tab Functionality, uncheck the checkbox"
add_check "4.1.6" "Ensure \"Stolen Device Protection\" Is Enabled" 2 "From the device: 1. Tap Settings 2. Tap Face ID & Passcode 3. Enter the passcode 4. Tap Stolen Device Protection. 5. Verify Stolen Device Protection is enabled." "From the device: 1. Tap Settings 2. Tap Face ID & Passcode 3. Enter the passcode 4. Tap Stolen Device Protection 5. Enable Stolen Device Protection"

# === Section 4.2 ===
add_check "4.2" "Ensure device is not obviously jailbroken or compromised" 1 "The ways a device is compromised can change over time, and thus it may prove to be hard to detect a compromised device. However, there are some indicators that are suspiscious and might mean an iOS de" "Restore the iOS to a known good state from a trusted computer: 1. Open iTunes. 2. Connect the iOS device to the computer with a USB cable. 3. Select your iOS device within iTunes. 4. Select Restore iP"

# === Section 4.5 ===
add_check "4.5" "Review \"iCloud Private Relay\" settings" 1 "From the device: 1. Tap Settings. 2. Tap <_The User's Name_> where Apple ID, iCloud, iTunes & App Store is displayed beneath. 3. Tap iCloud. 4. Tap Private Relay. 5. Verify that Private Relay is enabl" "From the device: 1. Tap Settings. 2. Tap <_The User's Name_> where Apple ID, iCloud, iTunes & App Store is displayed beneath. 3. Tap iCloud. 4. Tap Private Relay. 5. Enable Private Relay."

# === Section 4.6 ===
add_check "4.6" "Review \"Mail Privacy Protection\" settings" 1 "From the device: 1. Tap Settings. 2. Tap Mail. 3. Tap Privacy Protection. 4. Verify that Protect Mail Activity is enabled." "From the device: 1. Tap Settings. 2. Tap Mail. 3. Tap Privacy Protection. 4. Enable Protect Mail Activity."

# === Section 4.9 ===
add_check "4.9" "Ensure the latest iOS device architecture is used by highvalue targets" 2 "Ensure the device(s) deployed to high-value targets are of the latest generation architecture." "Replace the device(s). As of publication, the latest iOS device architectures are: • • • • • •  iPhone 13 and iPhone 13 Mini using the Apple A15 Bionic processor iPhone 13 Pro and iPhone 13 Pro Max us"

# === Section 2.1 ===
add_check "2.1.1" "Ensure a \"Consent Message\" has been \"Configured\"" 1 "" ""

# === Section 2.2 ===
add_check "2.2.1.4" "Ensure \"Force encrypted backups\" is set to \"Enabled\"" 1 "" ""
add_check "2.2.1.11" "Ensure \"Allow Handoff\" is set to \"Disabled\"" 1 "" ""
add_check "2.2.2.1" "Ensure \"Force fraud warning\" is set to \"Enabled\"" 1 "" ""

# === Section 2.3 ===
add_check "2.3.1" "Ensure \"Managed Safari Web Domains\" is \"Configured\"" 1 "" ""

# === Section 2.4 ===
add_check "2.4.1" "Ensure \"Allow simple value\" is set to \"Disabled\"" 1 "" ""
add_check "2.4.2" "Ensure \"Require alphanumeric value\" is set to \"Enabled\"" 1 "" ""

# === Section 2.6 ===
add_check "2.6.1" "Ensure \"VPN\" is \"Configured\"" 1 "" ""

# === Section 2.7 ===
add_check "2.7.2" "Ensure \"Allow Mail Drop\" is set to \"Disabled\"" 1 "" ""

# === Section 2.9 ===
add_check "2.9.1" "Ensure External Intelligence Extensions Is Disabled" 1 "" ""
add_check "2.9.2" "Ensure Notes Summarization Is Disabled" 1 "" ""
add_check "2.9.3" "Ensure Mail Summarization Is Disabled" 1 "" ""
add_check "2.9.4" "Ensure Writing Tools Is Disabled" 1 "" ""

# === Section 3.2 ===
add_check "3.2.1.4" "Ensure \"Allow iCloud backup\" is set to \"Disabled\"" 1 "" ""
add_check "3.2.1.6" "Review \"Allow iCloud Keychain\" settings" 1 "" ""
add_check "3.2.1.10" "Ensure \"Force encrypted backups\" is set to \"Enabled\"" 1 "" ""
add_check "3.2.1.24" "Ensure \"Allow Handoff\" is set to \"Disabled\"" 1 "" ""
add_check "3.2.2.1" "Ensure \"Force fraud warning\" is set to \"Enabled\"" 1 "" ""

# === Section 3.3 ===
add_check "3.3.1" "Ensure \"Managed Safari Web Domains\" is \"Configured\"" 1 "" ""

# === Section 3.4 ===
add_check "3.4.1" "Ensure \"Allow simple value\" is set to \"Disabled\"" 1 "" ""
add_check "3.4.2" "Ensure \"Require alphanumeric value\" is set to \"Enabled\"" 1 "" ""

# === Section 3.6 ===
add_check "3.6.1" "Ensure \"VPN\" is \"Configured\"" 1 "" ""

# === Section 3.7 ===
add_check "3.7.2" "Ensure 'Allow Mail Drop' is set to 'Disabled'" 1 "" ""

# === Section 3.9 ===
add_check "3.9.1" "Ensure \"If Lost, Return to...\" Message is \"Configured\"" 1 "" ""

# === Section 3.10 ===
add_check "3.10.1" "Ensure External Intelligence Extensions Is Disabled" 1 "" ""
add_check "3.10.2" "Ensure Notes Summarization Is Disabled" 1 "" ""
add_check "3.10.3" "Ensure Mail Summarization Is Disabled" 1 "" ""
add_check "3.10.4" "Ensure Writing Tools Is Disabled" 1 "" ""

# === Section 4.1 ===
add_check "4.1.1" "Review Manage Sharing & Access" 1 "" ""
add_check "4.1.2" "Review Emergency Reset" 1 "" ""
add_check "4.1.3" "Review Lockdown Mode" 1 "" ""
add_check "4.1.4" "Ensure \"App Privacy Report\" is enabled" 1 "" ""
add_check "4.1.5" "Review Airprint" 1 "" ""
add_check "4.1.6" "Ensure \"Stolen Device Protection\" Is Enabled" 1 "" ""

# === Section 4.5 ===
add_check "4.5" "Review \"iCloud Private Relay\" settings" 1 "" ""

# === Section 4.6 ===
add_check "4.6" "Review \"Mail Privacy Protection\" settings" 1 "" ""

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
