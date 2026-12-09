<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\Alert;

use Doctrine\ORM\EntityManagerInterface;
use Mautic\UserBundle\Entity\User;

/**
 * Admins ativos, que recebem a notificação de cada alerta.
 */
class AdminRecipients
{
    public function __construct(private EntityManagerInterface $entityManager)
    {
    }

    /**
     * @return User[]
     */
    public function findActiveAdmins(): array
    {
        return $this->entityManager->getRepository(User::class)->createQueryBuilder('u')
            ->join('u.role', 'r')
            ->where('r.isAdmin = :admin')
            ->andWhere('u.isPublished = :published')
            ->setParameter('admin', true)
            ->setParameter('published', true)
            ->getQuery()
            ->getResult();
    }
}
