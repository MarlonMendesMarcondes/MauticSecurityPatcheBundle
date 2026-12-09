<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\Alert;

use Doctrine\ORM\EntityManagerInterface;
use Mautic\UserBundle\Entity\User;

/**
 * Usuários do Mautic que têm o e-mail de um responsável: recebem o alerta
 * também no sino.
 */
class AdminRecipients
{
    public function __construct(private EntityManagerInterface $entityManager)
    {
    }

    /**
     * @param string[] $emails
     *
     * @return User[]
     */
    public function findByEmails(array $emails): array
    {
        if ([] === $emails) {
            return [];
        }

        return $this->entityManager->getRepository(User::class)->createQueryBuilder('u')
            ->where('LOWER(u.email) IN (:emails)')
            ->andWhere('u.isPublished = :published')
            ->setParameter('emails', array_map('strtolower', $emails))
            ->setParameter('published', true)
            ->getQuery()
            ->getResult();
    }
}
