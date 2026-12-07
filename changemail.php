<?php
/**
 * Extended User Profile
 *
 * @copyright       The ImpressCMS Project http://www.impresscms.org/
 * @license         LICENSE.txt
 * @license			GNU General Public License (GPL) http://www.gnu.org/licenses/old-licenses/gpl-2.0.html
 * @package         modules
 * @since           1.2
 * @author          Jan Pedersen
 * @author          The SmartFactory <www.smartfactory.ca>
 * @author	   		Sina Asghari (aka stranger) <pesian_stranger@users.sourceforge.net>
 * @version         $Id$
 */

include '../../mainfile.php';
if (!icms::$user || !$icmsConfigUser['allow_chgmail']) redirect_header(ICMS_URL.'/modules/'.basename(dirname(__FILE__)), 3, _NOPERM);
$profile_template = 'profile_changemail.html';
include 'header.php';

if (!isset($_POST['submit']) && !isset($_REQUEST['oldmail'])) {
	//show change email form
	$form = new icms_form_Theme(_MD_PROFILE_CHANGEMAIL, 'form', $_SERVER['REQUEST_URI'], 'post', true);
	$form->addElement(new icms_form_elements_Text(_MD_PROFILE_NEWMAIL, 'newmail', 15, 50), true);
	$form->addElement(new icms_form_elements_Button('', 'submit', _SUBMIT, 'submit'));
	$form->assign($icmsTpl);
} else {
	$profile_profile_handler = icms_getModuleHandler('profile', basename(dirname(__FILE__)), 'profile');
	$profile = $profile_profile_handler->get(icms::$user->getVar('uid'));

	/**
	 * Confirmation key: bound to the user, the requested address and the (secret, salted) password hash of the user.
	 * It can't be guessed and becomes invalid when another address is requested or the password changes.
	 */
	$makeKey = function ($newmail) {
		$secret = (defined('XOOPS_DB_SALT') ? XOOPS_DB_SALT : '').icms::$user->getVar('pass', 'n');
		return hash_hmac('sha256', icms::$user->getVar('uid').'|'.strtolower((string)$newmail), $secret);
	};

	if (!isset($_REQUEST['oldmail'])) {
		// the request has to come from the form on this site
		if (!icms::$security->check()) redirect_header(ICMS_URL.'/modules/'.basename(dirname(__FILE__)).'/changemail.php', 3, _NOPERM.'<br />'.implode('<br />', icms::$security->getErrors()));

		$newmail = isset($_POST['newmail']) ? trim((string)$_POST['newmail']) : '';
		if (!icms_core_DataFilter::checkVar($newmail, 'email', 0, 1)) {
			redirect_header(ICMS_URL.'/modules/'.basename(dirname(__FILE__)).'/changemail.php', 2, _MD_PROFILE_INVALIDMAIL);
		}
		// same checks as for registration (banned addresses, address already in use)
		icms_loadLanguageFile('core', 'user');
		$stop = icms::handler('icms_member_user')->userCheck(icms::$user->getVar('login_name', 'e'), icms::$user->getVar('uname', 'e'), $newmail, false, false, icms::$user->getVar('uid'));
		if (!empty($stop)) redirect_header(ICMS_URL.'/modules/'.basename(dirname(__FILE__)).'/changemail.php', 3, $stop);

		//send email to new email address with key
		$icmsMailer = new icms_messaging_Handler();
		$icmsMailer->useMail();
		$icmsMailer->setTemplateDir(ICMS_ROOT_PATH.'/modules/'.basename(dirname(__FILE__)).'/language/'.$icmsConfig['language'].'/mail_template');
		$icmsMailer->setTemplate('changemail.tpl');
		$icmsMailer->assign('SITENAME', $icmsConfig['sitename']);
		$icmsMailer->assign('X_UNAME', icms::$user->getVar('uname'));
		$icmsMailer->assign('ADMINMAIL', $icmsConfig['adminmail']);
		$icmsMailer->assign('SITEURL', ICMS_URL);
		$icmsMailer->assign('IP', $_SERVER['REMOTE_ADDR']);
		$icmsMailer->assign('NEWEMAIL_LINK', ICMS_URL.'/modules/'.basename(dirname(__FILE__)).'/changemail.php?code='.$makeKey($newmail).'&oldmail='.rawurlencode(icms::$user->getVar('email', 'n')));
		$icmsMailer->assign('NEWEMAIL', $newmail);
		$icmsMailer->setToEmails($newmail);
		$icmsMailer->setFromEmail($icmsConfig['adminmail']);
		$icmsMailer->setFromName($icmsConfig['sitename']);
		$icmsMailer->setSubject(sprintf(_MD_PROFILE_NEWEMAILREQ,$icmsConfig['sitename']));

		if ($icmsMailer->send()) {
			//set proposed email as the user's newemail
			$profile->setVar('newemail', $newmail);
			if ($profile_profile_handler->insert($profile)) redirect_header(ICMS_URL.'/', 2, _MD_PROFILE_NEWMAILMSGSENT);
		} else {
			//relevant error messages
			echo $icmsMailer->getErrors();
		}
	} else {
		//check unique key
		if (!isset($_GET['code'])) redirect_header(ICMS_URL, 2, _MD_PROFILE_CONFCODEMISSING);
		$code = trim((string)$_GET['code']);
		$newmail = (string)$profile->getVar('newemail', 'n');
		if ($newmail === '' || !hash_equals($makeKey($newmail), $code)) redirect_header (ICMS_URL.'/modules/'.basename(dirname(__FILE__)), 3, _MD_PROFILE_CONFCODEWRONG);

		// the address may have been taken in the meantime
		icms_loadLanguageFile('core', 'user');
		$stop = icms::handler('icms_member_user')->userCheck(icms::$user->getVar('login_name', 'e'), icms::$user->getVar('uname', 'e'), $newmail, false, false, icms::$user->getVar('uid'));
		if (!empty($stop)) redirect_header(ICMS_URL.'/modules/'.basename(dirname(__FILE__)), 3, $stop);

		//change email address to the proposed on
		icms::$user->setVar('email', $newmail);

		//update user data
		if (icms::handler('icms_member')->insertUser(icms::$user, true)) {
			// the confirmation link can only be used once
			$profile->setVar('newemail', '');
			$profile_profile_handler->insert($profile, true); // force: this is a GET request
			redirect_header(ICMS_URL.'/modules/'.basename(dirname(__FILE__)), 2, _MD_PROFILE_EMAILCHANGED);
		} else {
			echo implode('<br />', icms::$user->getErrors());
		}
	}
}
$icmsTpl->assign('profile_category_path', _MD_PROFILE_CHANGEMAIL);

include 'footer.php';