<?php
/**
 * Plugin Name:       OWASP Lab
 * Description:       Intentionally vulnerable WordPress plugin for OWASP Top 10 (2021) cybersecurity training. Localhost only.
 * Version:           0.1.0
 * Author:            Cybersecurity Workshop
 * License:           MIT
 * Text Domain:       owasp-lab
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Determine whether the current request/site host is localhost or 127.0.0.1.
 */
function lab_is_localhost(): bool {
	$allowed_hosts = array( '127.0.0.1', 'localhost' );
	$site_host     = strtolower( (string) wp_parse_url( home_url(), PHP_URL_HOST ) );

	if ( ! in_array( $site_host, $allowed_hosts, true ) ) {
		return false;
	}

	if ( isset( $_SERVER['HTTP_HOST'] ) && '' !== $_SERVER['HTTP_HOST'] ) {
		$raw_host = sanitize_text_field( wp_unslash( $_SERVER['HTTP_HOST'] ) );
		$host     = strtolower( (string) wp_parse_url( 'http://' . $raw_host, PHP_URL_HOST ) );
		return in_array( $host, $allowed_hosts, true );
	}

	return true;
}

if ( ! lab_is_localhost() ) {
	add_action(
		'admin_notices',
		static function (): void {
			echo '<div class="notice notice-error"><p>';
			echo esc_html__( 'OWASP Lab is disabled: this intentionally vulnerable plugin only runs on localhost or 127.0.0.1.', 'owasp-lab' );
			echo '</p></div>';
		}
	);
	return;
}

require_once __DIR__ . '/includes/helpers.php';
require_once __DIR__ . '/includes/seed.php';

register_activation_hook( __FILE__, 'lab_seed_data' );

/**
 * Return true when Secure Mode is enabled in plugin settings.
 */
function lab_secure(): bool {
	return (bool) get_option( 'lab_secure_mode', 0 );
}

/**
 * Register the "OWASP Lab" admin menu page.
 */
add_action(
	'admin_menu',
	static function (): void {
		add_menu_page(
			__( 'OWASP Lab', 'owasp-lab' ),
			__( 'OWASP Lab', 'owasp-lab' ),
			'manage_options',
			'owasp-lab',
			'lab_render_settings_page',
			'dashicons-shield-alt'
		);
	}
);

/**
 * Register the lab_secure_mode setting and settings UI fields.
 */
add_action(
	'admin_init',
	static function (): void {
		register_setting(
			'owasp_lab_settings',
			'lab_secure_mode',
			array(
				'type'              => 'integer',
				'sanitize_callback' => static function ( $value ): int {
					return empty( $value ) ? 0 : 1;
				},
				'default'           => 0,
			)
		);

		add_settings_section(
			'owasp_lab_main_section',
			__( 'Lab Mode Configuration', 'owasp-lab' ),
			static function (): void {
				echo '<p>' . esc_html__( 'Toggle between deliberately vulnerable behavior and hardened WordPress API implementations.', 'owasp-lab' ) . '</p>';
			},
			'owasp-lab'
		);

		add_settings_field(
			'lab_secure_mode',
			__( 'Secure mode', 'owasp-lab' ),
			static function (): void {
				$checked = lab_secure() ? 'checked="checked"' : '';
				echo '<label for="lab_secure_mode">';
				echo '<input type="checkbox" id="lab_secure_mode" name="lab_secure_mode" value="1" ' . $checked . ' /> ';
				echo esc_html__( 'Enable hardened code paths across all OWASP Lab modules', 'owasp-lab' );
				echo '</label>';
			},
			'owasp-lab',
			'owasp_lab_main_section'
		);
	}
);

/**
 * Handle the admin-only, nonce-protected "Reset lab data" action.
 */
add_action(
	'admin_post_lab_reset_data',
	static function (): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Forbidden.', 'owasp-lab' ), '', array( 'response' => 403 ) );
		}

		check_admin_referer( 'lab_reset_data', 'lab_reset_nonce' );
		lab_seed_data();

		wp_safe_redirect(
			add_query_arg(
				array(
					'page'      => 'owasp-lab',
					'lab_reset' => '1',
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}
);

/**
 * Render the OWASP Lab settings page.
 */
function lab_render_settings_page(): void {
	if ( ! current_user_can( 'manage_options' ) ) {
		return;
	}
	?>
	<div class="wrap">
		<h1><?php echo esc_html__( 'OWASP Lab', 'owasp-lab' ); ?></h1>
		<?php if ( isset( $_GET['lab_reset'] ) && '1' === $_GET['lab_reset'] ) : ?>
			<div class="notice notice-success is-dismissible">
				<p><?php echo esc_html__( 'Lab data has been reset.', 'owasp-lab' ); ?></p>
			</div>
		<?php endif; ?>
		<form action="options.php" method="post">
			<?php
			settings_fields( 'owasp_lab_settings' );
			do_settings_sections( 'owasp-lab' );
			submit_button();
			?>
		</form>
		<hr />
		<h2><?php echo esc_html__( 'Lab Data Management', 'owasp-lab' ); ?></h2>
		<p><?php echo esc_html__( 'Restore the seeded users, 5 sample posts, 10 lab_items rows, and 3 lab_secrets rows.', 'owasp-lab' ); ?></p>
		<form action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" method="post">
			<input type="hidden" name="action" value="lab_reset_data" />
			<?php wp_nonce_field( 'lab_reset_data', 'lab_reset_nonce' ); ?>
			<?php submit_button( __( 'Reset lab data', 'owasp-lab' ), 'secondary', 'submit', false ); ?>
		</form>
	</div>
	<?php
}

// Load all OWASP modules.
foreach ( glob( __DIR__ . '/modules/*.php' ) ?: array() as $lab_module_file ) {
	require_once $lab_module_file;
}
