<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\Admin;

use Doctrine\DBAL\Connection;

/**
 * Consultas diretas ao banco (DBAL), sem o ORM: o objetivo é ver o que está
 * gravado, inclusive o que foi inserido por fora do Mautic.
 */
class AdminDirectory
{
    public function __construct(private Connection $connection)
    {
    }

    /**
     * Admins ativos.
     *
     * @return array<int, array{username: string, email: string, role_id: int, role: string, password_fingerprint: string, date_added: ?string, created_by: ?string}>
     */
    public function activeAdmins(): array
    {
        $rows = $this->connection->fetchAllAssociative(sprintf(
            'SELECT u.id, u.username, u.email, u.password, u.date_added, u.created_by_user, r.id AS role_id, r.name AS role
               FROM %1$susers u JOIN %1$sroles r ON r.id = u.role_id
              WHERE r.is_admin = 1 AND u.is_published = 1',
            $this->prefix()
        ));

        $admins = [];

        foreach ($rows as $row) {
            $admins[(int) $row['id']] = [
                'username'             => (string) $row['username'],
                'email'                => (string) $row['email'],
                'role_id'              => (int) $row['role_id'],
                'role'                 => (string) $row['role'],
                // Só a impressão digital do hash vai para o estado em disco.
                'password_fingerprint' => substr(hash('sha256', (string) $row['password']), 0, 16),
                'date_added'           => null === $row['date_added'] ? null : (string) $row['date_added'],
                // Preenchido pelo Mautic na criação pela tela ou pela API; vazio em INSERT direto.
                'created_by'           => null === $row['created_by_user'] || '' === $row['created_by_user'] ? null : (string) $row['created_by_user'],
            ];
        }

        ksort($admins);

        return $admins;
    }

    /**
     * Registro do Mautic que explica o usuário virar admin: criação ou
     * alteração do usuário, ou alteração do perfil (role), a partir de $since
     * (UTC). Sem $since, qualquer data.
     *
     * @return array{user_name: string, ip_address: string, date_added: string, action: string}|null
     */
    public function auditTrail(int $userId, int $roleId, ?string $since): ?array
    {
        $sql = sprintf(
            "SELECT user_name, ip_address, date_added, CONCAT(object, ':', action) AS action
               FROM %saudit_log
              WHERE bundle = 'user'
                AND ((object = 'user' AND object_id = :user AND action IN ('create', 'update'))
                  OR (object = 'role' AND object_id = :role AND action IN ('create', 'update')))",
            $this->prefix()
        );
        $params = ['user' => $userId, 'role' => $roleId];

        if (null !== $since) {
            $sql .= ' AND date_added >= :since';
            $params['since'] = $since;
        }

        $row = $this->connection->fetchAssociative($sql.' ORDER BY id DESC LIMIT 1', $params);

        if (false === $row) {
            return null;
        }

        return [
            'user_name'  => (string) $row['user_name'],
            'ip_address' => (string) $row['ip_address'],
            'date_added' => (string) $row['date_added'],
            'action'     => (string) $row['action'],
        ];
    }

    private function prefix(): string
    {
        return defined('MAUTIC_TABLE_PREFIX') ? (string) MAUTIC_TABLE_PREFIX : '';
    }
}
