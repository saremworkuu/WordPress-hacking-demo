<?php
/**
 * Plugin Name:       WP OWASP Lab
 * Description:       Intentionally vulnerable WordPress training plugin covering OWASP Top 10 (2021) with per-module Vulnerable/Fixed toggles. Localhost only.
 * Version:           1.0.0
 * Author:            Nordwind Security Lab
 * License:           MIT
 * Text Domain:       wp-owasp-lab
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Check whether a host is localhost or a private RFC-1918 LAN IPv4 address.
 */
function wp_owasp_is_private_host( string $host ): bool {
	$host = strtolower( trim( $host ) );
	if ( 'localhost' === $host || '127.0.0.1' === $host ) {
		return true;
	}
	if ( false === filter_var( $host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
		return false;
	}
	// Allow only private/reserved IPv4 ranges (e.g. 10.x, 172.16-31.x, 192.168.x); block public IPs.
	return false === filter_var( $host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE );
}

/**
 * Local/LAN-only safety guard: refuse to run on public domains or public IP addresses.
 */
function wp_owasp_is_localhost(): bool {
	$site_host = (string) wp_parse_url( home_url(), PHP_URL_HOST );

	if ( ! wp_owasp_is_private_host( $site_host ) ) {
		return false;
	}

	if ( isset( $_SERVER['HTTP_HOST'] ) && '' !== $_SERVER['HTTP_HOST'] ) {
		$raw_host = sanitize_text_field( wp_unslash( $_SERVER['HTTP_HOST'] ) );
		$host     = (string) wp_parse_url( 'http://' . $raw_host, PHP_URL_HOST );
		return wp_owasp_is_private_host( $host );
	}

	return true;
}

if ( ! wp_owasp_is_localhost() ) {
	add_action(
		'admin_notices',
		static function (): void {
			echo '<div class="notice notice-error"><p>';
			echo esc_html__( 'WP OWASP Lab is disabled: this intentionally vulnerable plugin only runs on localhost or 127.0.0.1.', 'wp-owasp-lab' );
			echo '</p></div>';
		}
	);
	return;
}

/**
 * Return metadata for all 10 OWASP Top 10 (2021) modules.
 *
 * @return array<string, string>
 */
function wp_owasp_categories(): array {
	return array(
		'A01' => 'Broken Access Control',
		'A02' => 'Cryptographic Failures',
		'A03' => 'Injection (SQLi & XSS)',
		'A04' => 'Insecure Design',
		'A05' => 'Security Misconfiguration',
		'A06' => 'Vulnerable & Outdated Components (Placeholder)',
		'A07' => 'Identification & Authentication Failures',
		'A08' => 'Software & Data Integrity Failures',
		'A09' => 'Security Logging & Monitoring Failures',
		'A10' => 'Server-Side Request Forgery (SSRF)',
	);
}

/**
 * Check whether a specific OWASP module (e.g. 'A01') is in 'fixed' mode.
 */
function wp_owasp_is_fixed( string $id ): bool {
	$modes = get_option( 'lab_owasp_mode', array() );
	if ( ! is_array( $modes ) ) {
		return false;
	}
	$key = strtoupper( trim( $id ) );
	return isset( $modes[ $key ] ) && 'fixed' === $modes[ $key ];
}

/**
 * Ensure lab tables and default per-module options exist on plugin activation.
 */
register_activation_hook(
	__FILE__,
	static function (): void {
		global $wpdb;
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';

		$charset_collate = $wpdb->get_charset_collate();
		$items_table     = $wpdb->prefix . 'lab_items';
		$secrets_table   = $wpdb->prefix . 'lab_secrets';

		dbDelta(
			"CREATE TABLE {$items_table} (
				id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
				name varchar(100) NOT NULL,
				price decimal(10,2) NOT NULL DEFAULT 0.00,
				PRIMARY KEY  (id)
			) {$charset_collate};"
		);

		dbDelta(
			"CREATE TABLE {$secrets_table} (
				id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
				label varchar(100) NOT NULL,
				value varchar(255) NOT NULL,
				PRIMARY KEY  (id)
			) {$charset_collate};"
		);

		if ( 0 === (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$items_table}" ) ) {
			$items = array(
				array( 'name' => 'Fjord 2P Ultralight Tent', 'price' => 349.00 ),
				array( 'name' => 'Timberline 4-Season Bivy', 'price' => 229.00 ),
				array( 'name' => 'Cascadia 55L Alpine Pack', 'price' => 265.00 ),
				array( 'name' => 'RidgeRunner 28L Daypack', 'price' => 135.00 ),
				array( 'name' => 'Boreal 20F Down Quilt', 'price' => 295.00 ),
				array( 'name' => 'GaleForce Titanium Stove', 'price' => 74.00 ),
			);
			foreach ( $items as $item ) {
				$wpdb->insert( $items_table, $item, array( '%s', '%f' ) );
			}
		}

		if ( 0 === (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$secrets_table}" ) ) {
			$wpdb->insert( $secrets_table, array( 'label' => 'a03_flag', 'value' => 'FLAG{a03_union_secret}' ), array( '%s', '%s' ) );
			$wpdb->insert( $secrets_table, array( 'label' => 'staging_note', 'value' => 'nordwind-fake-internal-note' ), array( '%s', '%s' ) );
		}

		if ( false === get_option( 'lab_owasp_mode', false ) ) {
			$defaults = array();
			foreach ( array_keys( wp_owasp_categories() ) as $cat ) {
				$defaults[ $cat ] = 'vulnerable';
			}
			add_option( 'lab_owasp_mode', $defaults );
		}
	}
);

/**
 * Register Settings > OWASP Lab page.
 */
add_action(
	'admin_menu',
	static function (): void {
		add_options_page(
			__( 'WP OWASP Lab', 'wp-owasp-lab' ),
			__( 'OWASP Lab', 'wp-owasp-lab' ),
			'manage_options',
			'wp-owasp-lab',
			'wp_owasp_render_settings_page'
		);
	}
);

/**
 * Register lab_owasp_mode option via the Settings API.
 */
add_action(
	'admin_init',
	static function (): void {
		register_setting(
			'wp_owasp_lab_settings',
			'lab_owasp_mode',
			array(
				'type'              => 'array',
				'sanitize_callback' => static function ( $input ): array {
					$clean = array();
					foreach ( array_keys( wp_owasp_categories() ) as $cat ) {
						$val           = ( is_array( $input ) && isset( $input[ $cat ] ) ) ? $input[ $cat ] : 'vulnerable';
						$clean[ $cat ] = ( 'fixed' === $val ) ? 'fixed' : 'vulnerable';
					}
					return $clean;
				},
				'default'           => array(),
			)
		);
	}
);

/**
 * Render the Settings > OWASP Lab page with per-module Vulnerable / Fixed toggles.
 */
function wp_owasp_render_settings_page(): void {
	if ( ! current_user_can( 'manage_options' ) ) {
		return;
	}

	$categories = wp_owasp_categories();
	?>
	<div class="wrap">
		<h1><?php echo esc_html__( 'WP OWASP Lab — Per-Module Mode', 'wp-owasp-lab' ); ?></h1>
		<p><?php echo esc_html__( 'Toggle each OWASP Top 10 (2021) module independently between Vulnerable and Fixed mode, then replay your request.', 'wp-owasp-lab' ); ?></p>

		<form action="options.php" method="post">
			<?php settings_fields( 'wp_owasp_lab_settings' ); ?>
			<table class="widefat striped" style="max-width:780px;margin-top:12px;">
				<thead>
					<tr>
						<th>ID</th>
						<th>Category</th>
						<th>Mode</th>
					</tr>
				</thead>
				<tbody>
				<?php foreach ( $categories as $id => $label ) : ?>
					<?php $is_fixed = wp_owasp_is_fixed( $id ); ?>
					<tr>
						<td><strong><?php echo esc_html( $id ); ?></strong></td>
						<td><?php echo esc_html( $label ); ?></td>
						<td>
							<label style="margin-right:16px;">
								<input type="radio" name="lab_owasp_mode[<?php echo esc_attr( $id ); ?>]" value="vulnerable" <?php checked( ! $is_fixed ); ?> />
								<span style="color:#b32d2e;font-weight:600;">Vulnerable</span>
							</label>
							<label>
								<input type="radio" name="lab_owasp_mode[<?php echo esc_attr( $id ); ?>]" value="fixed" <?php checked( $is_fixed ); ?> />
								<span style="color:#007017;font-weight:600;">Fixed</span>
							</label>
						</td>
					</tr>
				<?php endforeach; ?>
				</tbody>
			</table>
			<?php submit_button( __( 'Save Module Modes', 'wp-owasp-lab' ) ); ?>
		</form>
	</div>
	<?php
}

// Load all 10 OWASP modules.
foreach ( glob( __DIR__ . '/modules/a*.php' ) ?: array() as $wp_owasp_module_file ) {
	require_once $wp_owasp_module_file;
}
