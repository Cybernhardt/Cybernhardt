import { createRemoteJWKSet, jwtVerify } from 'jose';

let jwksCache = null;
let cachedTeamDomain = null;

function getJWKS(teamDomain) {
  const normalized = teamDomain.replace(/\/$/, '');
  if (!jwksCache || cachedTeamDomain !== normalized) {
    jwksCache = createRemoteJWKSet(new URL(`${normalized}/cdn-cgi/access/certs`));
    cachedTeamDomain = normalized;
  }
  return jwksCache;
}

async function verifyAccessJWT(request, env) {
  const token = request.headers.get('Cf-Access-Jwt-Assertion');
  if (!token) {
    throw new Error('Missing Cf-Access-Jwt-Assertion header');
  }
  if (!env.TEAM_DOMAIN || !env.POLICY_AUD) {
    throw new Error('Server misconfigured: missing TEAM_DOMAIN or POLICY_AUD');
  }

  const JWKS = getJWKS(env.TEAM_DOMAIN);
  const issuer = env.TEAM_DOMAIN.replace(/\/$/, '');

  const { payload } = await jwtVerify(token, JWKS, {
    issuer,
    audience: env.POLICY_AUD,
  });

  if (!payload.email) {
    throw new Error('JWT payload missing email claim');
  }

  return payload.email.toLowerCase().trim();
}

function escapeHtml(str) {
  if (!str) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

const ITINERARY = {
  full_weekend: [
    {
      day_en: 'Friday, 15 October 2027',
      day_fr: 'Vendredi 15 octobre 2027',
      time: '19:00',
      title_en: 'Welcome Apéritif & Flammekueche',
      title_fr: 'Apéritif de bienvenue & Tartes Flambées',
      location: 'La Petite France, Strasbourg',
      desc_en: 'Casual evening drinks and Alsatian specialties by the canals to kick off the weekend together.',
      desc_fr: 'Verre de bienvenue et spécialités alsaciennes au bord des canaux pour lancer le week-end ensemble.'
    },
    {
      day_en: 'Saturday, 16 October 2027',
      day_fr: 'Samedi 16 octobre 2027',
      time: '14:30',
      title_en: 'Wedding Ceremony',
      title_fr: 'Cérémonie de mariage',
      location: 'Strasbourg (Venue details to follow)',
      desc_en: 'Please arrive by 14:00. Ceremony begins promptly at 14:30.',
      desc_fr: 'Merci d’arriver dès 14h00. La cérémonie débutera à 14h30 précises.'
    },
    {
      day_en: 'Saturday, 16 October 2027',
      day_fr: 'Samedi 16 octobre 2027',
      time: '16:00',
      title_en: 'Vin d’Honneur & Apéritif',
      title_fr: 'Vin d’Honneur & Apéritif',
      location: 'Reception Courtyard',
      desc_en: 'Crémant d’Alsace, canapés, music, and photographs in the garden.',
      desc_fr: 'Crémant d’Alsace, bouchées, musique et photos dans les jardins.'
    },
    {
      day_en: 'Saturday, 16 October 2027',
      day_fr: 'Samedi 16 octobre 2027',
      time: '19:00',
      title_en: 'Dinner & Evening Celebration',
      title_fr: 'Dîner & Soirée dansante',
      location: 'Main Reception Hall',
      desc_en: 'Seated dinner followed by speeches, cake, and dancing late into the night.',
      desc_fr: 'Dîner assis suivi des discours, de la pièce montée et de la soirée dansante.'
    },
    {
      day_en: 'Sunday, 17 October 2027',
      day_fr: 'Dimanche 17 octobre 2027',
      time: '11:00',
      title_en: 'Farewell Brunch',
      title_fr: 'Brunch d’adieu',
      location: 'Strasbourg Centre',
      desc_en: 'Drop by for coffee, viennoiseries, and a relaxed farewell before heading home.',
      desc_fr: 'Passez prendre un café et des viennoiseries avant votre retour.'
    }
  ],
  full_saturday: [
    {
      day_en: 'Saturday, 16 October 2027',
      day_fr: 'Samedi 16 octobre 2027',
      time: '14:30',
      title_en: 'Wedding Ceremony',
      title_fr: 'Cérémonie de mariage',
      location: 'Strasbourg (Venue details to follow)',
      desc_en: 'Please arrive by 14:00. Ceremony begins promptly at 14:30.',
      desc_fr: 'Merci d’arriver dès 14h00. La cérémonie débutera à 14h30 précises.'
    },
    {
      day_en: 'Saturday, 16 October 2027',
      day_fr: 'Samedi 16 octobre 2027',
      time: '16:00',
      title_en: 'Vin d’Honneur & Apéritif',
      title_fr: 'Vin d’Honneur & Apéritif',
      location: 'Reception Courtyard',
      desc_en: 'Crémant d’Alsace, canapés, music, and photographs in the garden.',
      desc_fr: 'Crémant d’Alsace, bouchées, musique et photos dans les jardins.'
    },
    {
      day_en: 'Saturday, 16 October 2027',
      day_fr: 'Samedi 16 octobre 2027',
      time: '19:00',
      title_en: 'Dinner & Evening Celebration',
      title_fr: 'Dîner & Soirée dansante',
      location: 'Main Reception Hall',
      desc_en: 'Seated dinner followed by speeches, cake, and dancing late into the night.',
      desc_fr: 'Dîner assis suivi des discours, de la pièce montée et de la soirée dansante.'
    }
  ],
  ceremony_apero: [
    {
      day_en: 'Saturday, 16 October 2027',
      day_fr: 'Samedi 16 octobre 2027',
      time: '14:30',
      title_en: 'Wedding Ceremony',
      title_fr: 'Cérémonie de mariage',
      location: 'Strasbourg (Venue details to follow)',
      desc_en: 'Please arrive by 14:00. Ceremony begins promptly at 14:30.',
      desc_fr: 'Merci d’arriver dès 14h00. La cérémonie débutera à 14h30 précises.'
    },
    {
      day_en: 'Saturday, 16 October 2027',
      day_fr: 'Samedi 16 octobre 2027',
      time: '16:00',
      title_en: 'Vin d’Honneur & Apéritif',
      title_fr: 'Vin d’Honneur & Apéritif',
      location: 'Reception Courtyard',
      desc_en: 'Join us after the ceremony for Crémant d’Alsace, canapés, and celebration.',
      desc_fr: 'Rejoignez-nous après la cérémonie autour d’un Crémant d’Alsace et de bouchées.'
    }
  ]
};

function renderPage(email, guest, lang = 'en') {
  const isFr = lang === 'fr';
  const tier = ITINERARY[guest.tier] ? guest.tier : 'ceremony_apero';
  const events = ITINERARY[tier];
  const existingRsvp = guest.rsvp || {};

  const tierLabels = {
    full_weekend: { en: 'Full Weekend Invitation', fr: 'Invitation Week-end Complet' },
    full_saturday: { en: 'Ceremony, Apéritif & Evening Dinner', fr: 'Cérémonie, Vin d’Honneur & Dîner' },
    ceremony_apero: { en: 'Ceremony & Vin d’Honneur', fr: 'Cérémonie & Vin d’Honneur' }
  };

  const eventsHtml = events
    .map(
      (ev) => `
      <div class="event-card">
        <div class="event-meta">
          <span class="event-day">${escapeHtml(isFr ? ev.day_fr : ev.day_en)}</span>
          <span class="event-time">${escapeHtml(ev.time)}</span>
        </div>
        <h3>${escapeHtml(isFr ? ev.title_fr : ev.title_en)}</h3>
        <p class="event-loc">${escapeHtml(ev.location)}</p>
        <p class="event-desc">${escapeHtml(isFr ? ev.desc_fr : ev.desc_en)}</p>
      </div>`
    )
    .join('');

  return `<!DOCTYPE html>
<html lang="${isFr ? 'fr' : 'en'}">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Justine &amp; Bernhardt — 16.10.2027 — Strasbourg</title>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Cormorant+Garamond:ital,wght@0,400;0,600;1,400&family=Montserrat:wght@300;400;500&display=swap" rel="stylesheet">
  <style>
    :root {
      --bg: #faf7f2;
      --card: #ffffff;
      --ink: #2c2a29;
      --muted: #6e6862;
      --accent: #7a8471;
      --accent-dark: #5f6857;
      --gold: #b89b6a;
      --border: #e6dfd5;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      background: var(--bg);
      color: var(--ink);
      font-family: 'Montserrat', sans-serif;
      font-weight: 300;
      line-height: 1.7;
      padding: 2rem 1rem 4rem;
    }
    .container {
      max-width: 720px;
      margin: 0 auto;
    }
    .top-bar {
      display: flex;
      justify-content: space-between;
      align-items: center;
      font-size: 0.78rem;
      color: var(--muted);
      margin-bottom: 2rem;
    }
    .lang-switch a {
      color: var(--muted);
      text-decoration: none;
      padding: 0.25rem 0.5rem;
      border-radius: 4px;
    }
    .lang-switch a.active {
      color: var(--ink);
      font-weight: 500;
      border-bottom: 1px solid var(--gold);
    }
    header {
      text-align: center;
      padding: 3rem 1.5rem;
      background: var(--card);
      border: 1px solid var(--border);
      margin-bottom: 2rem;
    }
    .eyebrow {
      text-transform: uppercase;
      letter-spacing: 0.22em;
      font-size: 0.72rem;
      color: var(--gold);
      margin-bottom: 1rem;
    }
    h1 {
      font-family: 'Cormorant Garamond', serif;
      font-weight: 400;
      font-size: clamp(2.4rem, 6vw, 3.6rem);
      letter-spacing: 0.04em;
      line-height: 1.15;
      margin-bottom: 0.75rem;
    }
    .amp {
      font-style: italic;
      color: var(--gold);
    }
    .date-place {
      font-family: 'Cormorant Garamond', serif;
      font-size: 1.35rem;
      letter-spacing: 0.08em;
      color: var(--muted);
      margin-bottom: 1.5rem;
    }
    .guest-badge {
      display: inline-block;
      padding: 0.45rem 1.1rem;
      border: 1px solid var(--border);
      background: var(--bg);
      font-size: 0.8rem;
      letter-spacing: 0.06em;
      color: var(--accent-dark);
    }
    section {
      background: var(--card);
      border: 1px solid var(--border);
      padding: 2.25rem 2rem;
      margin-bottom: 2rem;
    }
    h2 {
      font-family: 'Cormorant Garamond', serif;
      font-weight: 400;
      font-size: 1.9rem;
      text-align: center;
      margin-bottom: 0.35rem;
    }
    .section-sub {
      text-align: center;
      font-size: 0.8rem;
      text-transform: uppercase;
      letter-spacing: 0.14em;
      color: var(--gold);
      margin-bottom: 1.75rem;
    }
    .event-card {
      padding: 1.25rem 0;
      border-top: 1px solid var(--border);
    }
    .event-card:first-of-type {
      border-top: none;
      padding-top: 0;
    }
    .event-meta {
      display: flex;
      justify-content: space-between;
      font-size: 0.78rem;
      text-transform: uppercase;
      letter-spacing: 0.1em;
      color: var(--accent-dark);
      font-weight: 500;
      margin-bottom: 0.3rem;
    }
    .event-card h3 {
      font-family: 'Cormorant Garamond', serif;
      font-size: 1.45rem;
      font-weight: 600;
      margin-bottom: 0.2rem;
    }
    .event-loc {
      font-size: 0.85rem;
      color: var(--gold);
      margin-bottom: 0.4rem;
    }
    .event-desc {
      font-size: 0.92rem;
      color: var(--muted);
    }
    .form-group {
      margin-bottom: 1.25rem;
    }
    label {
      display: block;
      font-size: 0.8rem;
      text-transform: uppercase;
      letter-spacing: 0.1em;
      margin-bottom: 0.45rem;
      color: var(--ink);
      font-weight: 500;
    }
    select, input[type="text"], textarea {
      width: 100%;
      padding: 0.75rem 0.9rem;
      border: 1px solid var(--border);
      background: var(--bg);
      font-family: 'Montserrat', sans-serif;
      font-size: 0.92rem;
      color: var(--ink);
    }
    textarea { min-height: 90px; resize: vertical; }
    button {
      width: 100%;
