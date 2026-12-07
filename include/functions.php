<?php
/**
 * Helper functions of the profile module
 *
 * @copyright	The ImpressCMS Project
 * @license		http://www.gnu.org/licenses/old-licenses/gpl-2.0.html GNU General Public License (GPL)
 * @package		profile
 */

defined("ICMS_ROOT_PATH") or die("ICMS root path not defined");

if (!function_exists('profile_getPreviousPage')) {
	/**
	 * Get the previous page (referer) if it is a page of this site, otherwise a module page
	 *
	 * Replaces icms_getPreviousPage(), which was removed from the core in ImpressCMS 2.x.
	 *
	 * @param string $default page to return when no (local) referer is available, relative to the module or absolute
	 * @return string URL
	 */
	function profile_getPreviousPage($default = 'index.php') {
		$previous = isset(icms::$urls['previouspage']) ? (string)icms::$urls['previouspage'] : '';
		// only redirect to pages of this site to prevent open redirects
		if ($previous !== '' && strpos($previous, ICMS_URL.'/') === 0) return $previous;

		$moduleUrl = defined('PROFILE_URL') ? PROFILE_URL : ICMS_URL.'/modules/'.basename(dirname(__DIR__)).'/';
		if (strpos((string)$default, ICMS_URL.'/') === 0) return $default;
		return $moduleUrl.ltrim((string)$default, '/');
	}
}

if (!function_exists('profile_restrictPostToFields')) {
	/**
	 * Make sure icms_ipf_Controller::postDataToObject() can only change the whitelisted fields
	 *
	 * The IPF controller copies every var of the object from $_POST (including fields that were hidden
	 * from the form). Every field that is not whitelisted is reset to its current (stored or default) value,
	 * forced values are always applied.
	 *
	 * @param icms_ipf_Object $obj object that will be stored
	 * @param string $keyName name of the primary key
	 * @param array $allowedFields names of the fields the user may change
	 * @param array $forcedValues field => value pairs set by the server
	 */
	function profile_restrictPostToFields($obj, $keyName, array $allowedFields, array $forcedValues = array()) {
		foreach ($obj->vars as $key => $info) {
			// an upload is never accepted for a field that is not whitelisted, including the primary key
			if (!in_array($key, $allowedFields, true)) unset($_FILES['upload_'.$key], $_FILES[$key]);
			if ($key === $keyName) continue;

			$isImage = isset($info['data_type']) && $info['data_type'] == XOBJ_DTYPE_IMAGE;
			// remote URLs for images are never accepted on the user side
			unset($_POST['url_'.$key]);

			if (array_key_exists($key, $forcedValues)) {
				$_POST[$key] = $forcedValues[$key];
				unset($_POST['delete_'.$key], $_FILES['upload_'.$key], $_FILES[$key]); // the IPF controller accepts both names
				continue;
			}
			if (in_array($key, $allowedFields, true)) continue;

			$_POST[$key] = $obj->getVar($key, 'n');
			unset($_POST['delete_'.$key], $_FILES['upload_'.$key], $_FILES[$key]); // the IPF controller accepts both names
			if ($isImage) unset($_POST[$key]);
		}
	}
}

if (!function_exists('profile_storeUserObject')) {
	/**
	 * Store an object submitted from the user side of the module
	 *
	 * Checks that the current user may create (handler::userCanSubmit()) or edit (object::userCanEditAndDelete())
	 * the object and restricts the submitted data to the whitelisted fields before using the IPF controller.
	 *
	 * @param icms_ipf_Handler $handler handler of the object
	 * @param array $allowedFields fields the user may change
	 * @param array|callable $forcedValues field => value pairs set by the server, or callable($obj) returning them
	 * @param string $createdMsg message when a new object was created
	 * @param string $modifiedMsg message when an existing object was modified
	 * @param string|false $redirectPage redirect page
	 * @param callable|null $authorize optional callable($obj) replacing the default permission check
	 */
	function profile_storeUserObject($handler, array $allowedFields, $forcedValues, $createdMsg, $modifiedMsg, $redirectPage = false, $authorize = null) {
		$keyName = $handler->keyName;
		$id = isset($_POST[$keyName]) ? (int)$_POST[$keyName] : 0;
		$obj = $handler->get($id);

		if ($id > 0 && $obj->isNew()) redirect_header(profile_getPreviousPage(), 3, _NOPERM);
		if (!is_object(icms::$user)) redirect_header(profile_getPreviousPage(), 3, _NOPERM);

		if (is_callable($authorize)) {
			$allowed = (bool)call_user_func($authorize, $obj);
		} elseif ($obj->isNew()) {
			$allowed = method_exists($handler, 'userCanSubmit') && $handler->userCanSubmit();
		} else {
			$allowed = $obj->userCanEditAndDelete();
		}
		if (!$allowed) redirect_header(profile_getPreviousPage(), 3, _NOPERM);

		if (is_callable($forcedValues)) $forcedValues = call_user_func($forcedValues, $obj);
		profile_restrictPostToFields($obj, $keyName, $allowedFields, (array)$forcedValues);
		$_POST[$keyName] = $obj->isNew() ? 0 : $id;

		$controller = new icms_ipf_Controller($handler);
		return $controller->storeFromDefaultForm($createdMsg, $modifiedMsg, $redirectPage);
	}
}

if (!function_exists('profile_userIsWebmaster')) {
	/**
	 * Check whether a user is a member of the webmasters group
	 *
	 * @param icms_member_user_Object|null $user user
	 * @return bool
	 */
	function profile_userIsWebmaster($user) {
		return is_object($user) && in_array(ICMS_GROUP_ADMIN, $user->getGroups());
	}
}

if (!function_exists('profile_canManageUser')) {
	/**
	 * Check whether the current user may change the account (password, email, level, ...) of $user
	 *
	 * Module administrators may manage other users, but only webmasters may manage webmasters.
	 *
	 * @param icms_member_user_Object $user user to manage
	 * @return bool
	 */
	function profile_canManageUser($user) {
		if (!is_object(icms::$user) || !is_object($user)) return false;
		if ($user->getVar('uid') == icms::$user->getVar('uid')) return true;
		if (!profile_userIsModuleAdmin()) return false;
		if (profile_userIsWebmaster($user) && !profile_userIsWebmaster(icms::$user)) return false;
		return true;
	}
}

if (!function_exists('profile_loadImage')) {
	/**
	 * Load an image with WideImage
	 *
	 * ImpressCMS 2.1 ships WideImage as a Composer library in the WideImage namespace,
	 * older versions shipped the global WideImage class.
	 *
	 * @param string $file path to the image
	 * @return object WideImage image object
	 */
	function profile_loadImage($file) {
		if (class_exists('WideImage\WideImage')) return \WideImage\WideImage::load($file);
		return WideImage::load($file);
	}
}

if (!function_exists('profile_userIsModuleAdmin')) {
	/**
	 * Check whether the current user is an administrator of the profile module
	 *
	 * icms_member_user_Object::isAdmin() without a module id uses $GLOBALS['xoopsModule'], which no longer exists
	 * in ImpressCMS 2.1 (it then checks the system module), so the module id is passed explicitly.
	 *
	 * @return bool
	 */
	function profile_userIsModuleAdmin() {
		static $mid = null;
		if (!is_object(icms::$user)) return false;
		if ($mid === null) {
			$module = icms::handler('icms_module')->getByDirname(basename(dirname(dirname(__FILE__))));
			$mid = is_object($module) ? (int)$module->getVar('mid') : 0;
		}
		return $mid > 0 && icms::$user->isAdmin($mid);
	}
}
