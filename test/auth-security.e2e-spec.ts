import { Test, TestingModule } from '@nestjs/testing';
import { INestApplication } from '@nestjs/common';
import request from 'supertest';
import { App } from 'supertest/types.js';
import { AppModule } from '../src/app.module.js';
import { configureApp } from '../src/app.config.js';
import { PrismaService } from '../src/prisma/prisma.service.js';

describe('Security Test Cases (e2e)', () => {
  let app: INestApplication<App>;
  let prisma: PrismaService;

  const suffix = Date.now();
  const userAEmail = `user-a-${suffix}@example.com`;
  const userBEmail = `user-b-${suffix}@example.com`;
  const password = 'Password123!';

  let userAToken = '';
  let userBToken = '';
  const createdUserIds: string[] = [];

  beforeAll(async () => {
    const moduleFixture: TestingModule = await Test.createTestingModule({
      imports: [AppModule],
    }).compile();

    app = moduleFixture.createNestApplication();
    configureApp(app);
    await app.init();

    prisma = app.get(PrismaService);

    const regA = await request(app.getHttpServer())
      .post('/auth/register')
      .send({ email: userAEmail, password })
      .expect(201);
    userAToken = regA.body.accessToken;
    createdUserIds.push(regA.body.user.id);

    const regB = await request(app.getHttpServer())
      .post('/auth/register')
      .send({ email: userBEmail, password })
      .expect(201);
    userBToken = regB.body.accessToken;
    createdUserIds.push(regB.body.user.id);
  });

  afterAll(async () => {
    if (createdUserIds.length > 0) {
      await prisma.user.deleteMany({
        where: { id: { in: createdUserIds } },
      });
    }
    await app.close();
  });

  it('1. Tanpa token: GET /auth/me harus 401', async () => {
    await request(app.getHttpServer()).get('/auth/me').expect(401);
  });

  it('2. Token diubah: ubah payload JWT harus 401', async () => {
    const [header, , signature] = userAToken.split('.');
    const tamperedPayload = Buffer.from(
      JSON.stringify({ sub: 'tampered-id', email: 'hacker@example.com' }),
    ).toString('base64url');
    const tamperedToken = `${header}.${tamperedPayload}.${signature}`;

    await request(app.getHttpServer())
      .get('/auth/me')
      .set('Authorization', `Bearer ${tamperedToken}`)
      .expect(401);
  });

  it('3. Salah role: pengguna biasa membuka endpoint admin harus 403', async () => {
    await request(app.getHttpServer())
      .get('/datasets/admin/all')
      .set('Authorization', `Bearer ${userAToken}`)
      .expect(403);
  });

  it('4. IDOR: pengguna A meminta dataset milik B harus 403', async () => {
    const datasetB = await request(app.getHttpServer())
      .post('/datasets')
      .set('Authorization', `Bearer ${userBToken}`)
      .send({ title: 'Dataset milik B' })
      .expect(201);

    await request(app.getHttpServer())
      .get(`/datasets/${datasetB.body.id}`)
      .set('Authorization', `Bearer ${userAToken}`)
      .expect(403);
  });

  it('5. Brute force: percobaan login ke-6 dalam 1 menit harus 429', async () => {
    for (let i = 0; i < 5; i++) {
      await request(app.getHttpServer())
        .post('/auth/login')
        .send({ email: userAEmail, password: 'wrong-password' })
        .expect(401);
    }

    await request(app.getHttpServer())
      .post('/auth/login')
      .send({ email: userAEmail, password: 'wrong-password' })
      .expect(429);
  });

  it('6. Input asing: tambahkan role saat registrasi harus 400', async () => {
    await request(app.getHttpServer())
      .post('/auth/register')
      .send({
        email: `extra-${suffix}@example.com`,
        password,
        role: 'admin',
      })
      .expect(400);
  });
});
