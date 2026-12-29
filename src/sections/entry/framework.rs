//! Android's own classes that a manifest can name directly.

/// The public classes of Android that a manifest can name without a subclass in
/// the app. Without this list, an app that names `android.app.Application` would
/// look packed.
///
/// These are the subclasses of `Application`, `Activity`, `Service`,
/// `BroadcastReceiver`, `ContentProvider` and `AppComponentFactory`, and those
/// classes themselves, that are not abstract in Android 16's list of public
/// classes. Android cannot create an abstract class.
/// <https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-16.0.0_r1/core/api/current.txt>
///
/// A class that is absent from this list shows as missing. Accepting every name
/// that starts with `android.` would instead let a packer hide a missing class
/// under an invented name.
pub const FRAMEWORK: [&str; 22] = [
    "android.accounts.AccountAuthenticatorActivity",
    "android.app.Activity",
    "android.app.ActivityGroup",
    "android.app.AliasActivity",
    "android.app.AppComponentFactory",
    "android.app.Application",
    "android.app.ExpandableListActivity",
    "android.app.ListActivity",
    "android.app.NativeActivity",
    "android.app.TabActivity",
    "android.app.admin.DelegatedAdminReceiver",
    "android.app.admin.DeviceAdminReceiver",
    "android.app.admin.DeviceAdminService",
    "android.appwidget.AppWidgetProvider",
    "android.content.SearchRecentSuggestionsProvider",
    "android.inputmethodservice.InputMethodService",
    "android.net.VpnService",
    "android.service.carrier.CarrierMessagingClientService",
    "android.service.dreams.DreamService",
    "android.service.quicksettings.TileService",
    "android.service.voice.VoiceInteractionService",
    "android.telephony.mbms.MbmsDownloadReceiver",
];
